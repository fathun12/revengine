using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using BepInEx;
using HarmonyLib;
using UnityEngine;

namespace RevengineLogger
{
    [BepInPlugin("revengine.logger", "Revengine Logger", "0.1.0")]
    public class Plugin : BaseUnityPlugin
    {
        private const int KeyF8 = 0x77;
        private const int MaxLines = 5000;
        private const BindingFlags All = BindingFlags.Instance | BindingFlags.Static
            | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.FlattenHierarchy;
        private static readonly object Sync = new object();
        private static string logPath;
        private static int lines;
        private static int marks;
        private static Type schoolType;
        private static PropertyInfo moneyProp;
        private bool wasDown;

        [DllImport("user32.dll")]
        private static extern short GetAsyncKeyState(int vKey);

        private void Awake()
        {
            var dir = Path.Combine(Paths.BepInExRootPath, "revengine");
            Directory.CreateDirectory(dir);
            logPath = Path.Combine(dir, "runtime.log");
            File.WriteAllText(logPath, "# revengine runtime log " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + Environment.NewLine);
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
            }
            catch (Exception e)
            {
                Write("ERROR | " + e.Message);
            }
        }

        private void Update()
        {
            var down = (GetAsyncKeyState(KeyF8) & 0x8000) != 0;
            if (down && !wasDown && Application.isFocused)
            {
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
                var target = schoolType.GetMethod(method, All);
                if (target == null)
                {
                    Write("ERROR | method " + method + " tidak ketemu");
                    return;
                }
                harmony.Patch(target, postfix: new HarmonyMethod(typeof(Plugin), postfix));
                Write("OK | hook " + method);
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
                if (__args[0] != null && __args[0].ToString() == "Gold") return; // AddMoney already logged it
                Write("MATA UANG | " + __args[0] + " " + Signed(__args[1]) + " | jenis=" + __args[2]);
            }
            catch (Exception e)
            {
                Write("ERROR | ModifyCurrency: " + e.Message);
            }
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
                File.AppendAllText(logPath, DateTime.Now.ToString("HH:mm:ss") + " | " + text + Environment.NewLine);
            }
        }
    }
}