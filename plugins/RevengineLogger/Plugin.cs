using System;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using BepInEx;
using HarmonyLib;
using UnityEngine;

namespace RevengineLogger
{
    [BepInPlugin("revengine.logger", "Revengine Logger", "0.2.0")]
    public class Plugin : BaseUnityPlugin
    {
        private const int MarkKey = 0x4D; // M, used together with Ctrl + Shift
        private const int KeyCtrl = 0x11;
        private const int KeyShift = 0x10;
        private static readonly System.Collections.Generic.Dictionary<string, long[]> batched = new System.Collections.Generic.Dictionary<string, long[]>();
        private static readonly string[] BatchedKinds = { "Sales", "Tuition", "Recycle" };
        private const int MaxLines = 5000;
        private const int HpLimit = 150;
        private const BindingFlags All = BindingFlags.Instance | BindingFlags.Static
            | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.FlattenHierarchy;
        private static readonly object Sync = new object();
        private static string logPath;
        private static int lines;
        private static int marks;
        private static Type schoolType;
        private const BindingFlags Declared = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
        private static readonly System.Collections.Generic.Dictionary<string, int> hpLines = new System.Collections.Generic.Dictionary<string, int>();
        private static PropertyInfo characterHp, characterMaxHp, furnitureHp, furnitureMaxHp;
        private static bool hpErrorShown;
        private static PropertyInfo moneyProp;
        private bool wasDown;
        private float lastFlush;

        [DllImport("user32.dll")]
        private static extern short GetAsyncKeyState(int vKey);

        private void Awake()
        {
            var dir = Path.Combine(Paths.BepInExRootPath, "revengine");
            Directory.CreateDirectory(dir);
            logPath = Path.Combine(dir, "runtime.log");
            File.WriteAllText(logPath, "# revengine runtime log " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + Environment.NewLine);
            try
            {
                var harmony = new Harmony("revengine.logger");
                schoolType = Type.GetType("ProjectSchoolNs.SchoolNs.SchoolModule, Assembly-CSharp");
                if (schoolType == null)
                {
                    Write("ERROR | class SchoolModule tidak ketemu");
                    return;
                }
                moneyProp = schoolType.GetProperty("money");
                Hook(harmony, "AddMoney", nameof(AfterAddMoney));
                Hook(harmony, "ModifyCurrency", nameof(AfterModifyCurrency));
                if (Config.Bind("Catat", "HP", true, "Catat perubahan HP karakter dan perabot (true/false)").Value)
                    HookHp(harmony);
            }
            catch (Exception e)
            {
                Write("ERROR | " + e.Message);
            }
        }

        private static bool Held(int key)
        {
            return (GetAsyncKeyState(key) & 0x8000) != 0;
        }

        private void Update()
        {
            if (Time.realtimeSinceStartup - lastFlush > 5f)
            {
                lastFlush = Time.realtimeSinceStartup;
                FlushSales();
            }
            var down = Held(MarkKey) && Held(KeyCtrl) && Held(KeyShift);
            if (down && !wasDown && Application.isFocused)
            {
                FlushSales();
                marks++;
                string gold;
                try { gold = Gold(FindSchool()); } catch (Exception) { gold = "?"; }
                Write("TANDA " + marks + " | total=" + gold);
            }
            wasDown = down;
        }

        private static void Hook(Harmony harmony, string method, string postfix)
        {
            try
            {
                var count = 0;
                foreach (var target in schoolType.GetMethods(All))
                {
                    if (target.Name != method || target.DeclaringType != schoolType) continue;
                    harmony.Patch(target, postfix: new HarmonyMethod(typeof(Plugin), postfix));
                    count++;
                }
                Write(count > 0 ? "OK | hook " + method + " (" + count + " versi)" : "ERROR | method " + method + " tidak ketemu");
            }
            catch (Exception e)
            {
                Write("ERROR | hook " + method + ": " + e.Message);
            }
        }

        public static void AfterAddMoney(object __instance, object[] __args)
        {
            try
            {
                var kind = Convert.ToString(__args[1]);
                if (Array.IndexOf(BatchedKinds, kind) >= 0)
                {
                    Batch("UANG|" + kind, Convert.ToInt32(__args[0]));
                    return;
                }
                FlushSales();
                Write("UANG | " + Signed(__args[0]) + " | jenis=" + __args[1] + " | total=" + Gold(__instance));
            }
            catch (Exception e)
            {
                Write("ERROR | AddMoney: " + e.Message);
            }
        }

        public static void AfterModifyCurrency(object __instance, object[] __args)
        {
            try
            {
                if (__args.Length > 0 && __args[0] != null && __args[0].ToString() == "Gold") return; // AddMoney already logged it
                long amount;
                if (__args.Length >= 2 && long.TryParse(Convert.ToString(__args[1], CultureInfo.InvariantCulture), out amount))
                    Batch("SKOR|" + Convert.ToString(__args[0]), amount);
                else
                    Write("MATA UANG | " + string.Join(", ", Array.ConvertAll(__args, a => Convert.ToString(a))));
            }
            catch (Exception e)
            {
                Write("ERROR | ModifyCurrency: " + e.Message);
            }
        }

        private static void Batch(string key, long amount)
        {
            lock (Sync)
            {
                long[] row;
                if (!batched.TryGetValue(key, out row)) batched[key] = row = new long[2];
                row[0]++;
                row[1] += amount;
            }
        }

        private static void FlushSales()
        {
            var output = new System.Collections.Generic.List<string>();
            lock (Sync)
            {
                foreach (var pair in batched)
                {
                    var parts = pair.Key.Split('|');
                    var sum = pair.Value[1];
                    var signed = (sum > 0 ? "+" : "") + sum;
                    if (parts[0] == "UANG")
                        output.Add("UANG | " + signed + " | jenis=" + parts[1] + " | " + pair.Value[0] + " transaksi");
                    else
                        output.Add("MATA UANG | " + parts[1] + " | " + signed + " | " + pair.Value[0] + " kejadian");
                }
                batched.Clear();
            }
            foreach (var line in output) Write(line);
        }

        private static void HookHp(Harmony harmony)
        {
            HookHpSetter(harmony, "Lanka.CharacterSystem.CharacterEntity", nameof(BeforeCharacterHp), out characterHp, out characterMaxHp);
            HookHpSetter(harmony, "ProjectSchoolNs.WorldNs.FurnitureInstance", nameof(BeforeFurnitureHp), out furnitureHp, out furnitureMaxHp);
        }

        private static void HookHpSetter(Harmony harmony, string typeName, string prefix, out PropertyInfo hp, out PropertyInfo max)
        {
            hp = null;
            max = null;
            try
            {
                var type = Type.GetType(typeName + ", Assembly-CSharp");
                if (type == null)
                {
                    Write("ERROR | class " + typeName + " tidak ketemu");
                    return;
                }
                hp = type.GetProperty("HP", Declared);
                max = type.GetProperty("MaxHP", Declared);
                var setter = hp == null ? null : hp.GetSetMethod(true);
                if (setter == null)
                {
                    Write("ERROR | setter HP di " + typeName + " tidak ketemu");
                    return;
                }
                harmony.Patch(setter, prefix: new HarmonyMethod(typeof(Plugin), prefix));
                Write("OK | hook HP " + typeName);
            }
            catch (Exception e)
            {
                Write("ERROR | hook HP " + typeName + ": " + e.Message);
            }
        }

        public static void BeforeCharacterHp(object __instance, float __0)
        {
            LogHp("karakter", __instance, __0, characterHp, characterMaxHp);
        }

        public static void BeforeFurnitureHp(object __instance, float __0)
        {
            LogHp("perabot", __instance, __0, furnitureHp, furnitureMaxHp);
        }

        private static void LogHp(string kind, object instance, float value, PropertyInfo hp, PropertyInfo max)
        {
            try
            {
                if (hp == null || instance == null) return;
                var old = Convert.ToSingle(hp.GetValue(instance, null));
                if (Math.Abs(old - value) < 0.001f) return;
                if (old < 0.001f && max != null && Math.Abs(Convert.ToSingle(max.GetValue(instance, null)) - value) < 0.001f) return;
                lock (Sync)
                {
                    int n;
                    hpLines.TryGetValue(kind, out n);
                    hpLines[kind] = n + 1;
                    if (n > HpLimit) return;
                    if (n == HpLimit)
                    {
                        Write("CATATAN | HP " + kind + ": batas " + HpLimit + " baris tercapai, sisanya diabaikan");
                        return;
                    }
                }
                var maxText = "?";
                try
                {
                    if (max != null) maxText = Num(Convert.ToSingle(max.GetValue(instance, null)));
                }
                catch (Exception)
                {
                }
                var id = System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(instance);
                Write("HP | " + kind + " | id=" + id + " | " + Num(old) + " -> " + Num(value)
                    + " (" + (value - old > 0 ? "+" : "") + Num(value - old) + ") | max=" + maxText);
            }
            catch (Exception e)
            {
                if (!hpErrorShown)
                {
                    hpErrorShown = true;
                    Write("ERROR | HP " + kind + ": " + e.Message);
                }
            }
        }

        private static string Num(float value)
        {
            return value.ToString("0.##", CultureInfo.InvariantCulture);
        }

        private static string Signed(object value)
        {
            var n = Convert.ToInt32(value);
            return (n > 0 ? "+" : "") + n;
        }

        private static string Gold(object school)
        {
            if (school == null || moneyProp == null) return "?";
            return Convert.ToString(moneyProp.GetValue(school, null));
        }

        private static object FindSchool()
        {
            var baseType = schoolType == null ? null : schoolType.BaseType;
            if (baseType == null) return null;
            var prop = baseType.GetProperty("Instance", All);
            if (prop != null) return prop.GetValue(null, null);
            var field = baseType.GetField("Instance", All);
            return field == null ? null : field.GetValue(null);
        }

        private static void Write(string text)
        {
            lock (Sync)
            {
                if (logPath == null || lines >= MaxLines) return;
                lines++;
                File.AppendAllText(logPath, DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture) + " | " + text + Environment.NewLine);
            }
        }
    }
}