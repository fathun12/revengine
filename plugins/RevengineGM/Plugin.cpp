// RevengineGM: read-only logger for GameMaker games (Aurie + YYToolkit).
// Hooks the scripts listed in <game>\revengine\targets.txt, counts calls and sums the first numeric argument.
// Never changes arguments or return values. Writes <game>\revengine\runtime.log (format read by revengine runtime.py).
#define NOMINMAX
#include <Windows.h>
#include <YYToolkit/YYTK_Shared.hpp>

#include <array>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

using namespace Aurie;
using namespace YYTK;
namespace fsys = std::filesystem;

namespace
{
	constexpr size_t kMaxTargets = 128;
	constexpr int kMaxLines = 5000;
	constexpr int kMaxSample = 4;
	constexpr int kFlushSeconds = 5;

	struct Agg
	{
		long long count = 0;
		double sum = 0;
		bool hasSum = false;
		std::string last;
	};

	std::mutex g_logMutex;
	std::mutex g_aggMutex;
	fsys::path g_logPath;
	int g_lines = 0;
	int g_marks = 0;
	std::vector<std::string> g_names;
	std::vector<std::string> g_hookIds;
	std::array<Agg, kMaxTargets> g_agg;
	std::array<PVOID, kMaxTargets> g_trampolines{};
	bool g_recordErrorShown = false;

	std::string Stamp(const char* format)
	{
		std::time_t t = std::time(nullptr);
		std::tm tm{};
		localtime_s(&tm, &t);
		char buffer[32]{};
		std::strftime(buffer, sizeof(buffer), format, &tm);
		return buffer;
	}

	void Write(const std::string& text)
	{
		std::lock_guard<std::mutex> lock(g_logMutex);
		if (g_logPath.empty() || g_lines >= kMaxLines)
			return;
		g_lines++;
		std::ofstream file(g_logPath, std::ios::app);
		file << Stamp("%H:%M:%S") << " | " << text << "\n";
	}

	std::string Num(double value)
	{
		char buffer[64]{};
		std::snprintf(buffer, sizeof(buffer), "%.2f", value);
		std::string s = buffer;
		while (s.back() == '0')
			s.pop_back();
		if (s.back() == '.')
			s.pop_back();
		if (s == "-0")
			s = "0";
		return s;
	}

	bool TryNumber(const RValue* value, double& out)
	{
		if (!value)
			return false;
		int kind = static_cast<int>(value->m_Kind) & 0x00FFFFFF;
		if (kind == 0 || kind == 7 || kind == 10) // real, int32, int64
		{
			out = value->ToDouble();
			return true;
		}
		return false;
	}

	void Record(size_t index, int argc, RValue** argv)
	{
		double number = 0;
		bool found = false;
		std::string sample = "args=";
		for (int i = 0; argv && i < argc; i++)
		{
			double d = 0;
			bool numeric = TryNumber(argv[i], d);
			if (numeric && !found)
			{
				number = d;
				found = true;
			}
			if (i < kMaxSample)
			{
				if (i > 0)
					sample += ",";
				sample += numeric ? Num(d) : "-";
			}
		}
		std::lock_guard<std::mutex> lock(g_aggMutex);
		Agg& a = g_agg[index];
		a.count++;
		if (found)
		{
			a.sum += number;
			a.hasSum = true;
		}
		a.last = sample;
	}

	template <size_t I>
	RValue& ScriptHook(CInstance* Self, CInstance* Other, RValue& Result, int ArgumentCount, RValue** Arguments)
	{
		auto original = reinterpret_cast<PFUNC_YYGMLScript>(g_trampolines[I]);
		RValue& out = original(Self, Other, Result, ArgumentCount, Arguments);
		try
		{
			Record(I, ArgumentCount, Arguments);
		}
		catch (...)
		{
			if (!g_recordErrorShown)
			{
				g_recordErrorShown = true;
				Write("ERROR | pencatatan gagal untuk satu kejadian");
			}
		}
		return out;
	}

	template <size_t... I>
	std::array<PFUNC_YYGMLScript, sizeof...(I)> MakeHooks(std::index_sequence<I...>)
	{
		return { &ScriptHook<I>... };
	}

	const auto kHooks = MakeHooks(std::make_index_sequence<kMaxTargets>{});

	void FlushWatch()
	{
		std::vector<std::string> output;
		{
			std::lock_guard<std::mutex> lock(g_aggMutex);
			for (size_t i = 0; i < g_names.size(); i++)
			{
				Agg& a = g_agg[i];
				if (a.count == 0)
					continue;
				std::string text = "PANTAU | " + g_names[i] + " | " + std::to_string(a.count) + " kejadian";
				if (a.hasSum)
					text += " | selisih " + std::string(a.sum > 0 ? "+" : "") + Num(a.sum);
				text += " | terakhir=" + a.last;
				output.push_back(text);
				a = Agg{};
			}
		}
		for (const auto& line : output)
			Write(line);
	}

	bool GameFocused()
	{
		DWORD pid = 0;
		HWND window = GetForegroundWindow();
		if (!window)
			return false;
		GetWindowThreadProcessId(window, &pid);
		return pid == GetCurrentProcessId();
	}

	void FrameCallback(FWFrame& Context)
	{
		UNREFERENCED_PARAMETER(Context);
		static auto lastFlush = std::chrono::steady_clock::now();
		static bool wasDown = false;

		auto now = std::chrono::steady_clock::now();
		if (now - lastFlush >= std::chrono::seconds(kFlushSeconds))
		{
			lastFlush = now;
			FlushWatch();
		}

		bool down = (GetAsyncKeyState('M') & 0x8000) && (GetAsyncKeyState(VK_CONTROL) & 0x8000) && (GetAsyncKeyState(VK_SHIFT) & 0x8000);
		if (down && !wasDown && GameFocused())
		{
			FlushWatch();
			g_marks++;
			Write("TANDA " + std::to_string(g_marks));
		}
		wasDown = down;
	}

	std::string Trim(const std::string& text)
	{
		size_t start = text.find_first_not_of(" \t\r\n");
		if (start == std::string::npos)
			return "";
		size_t end = text.find_last_not_of(" \t\r\n");
		return text.substr(start, end - start + 1);
	}
}

extern "C" __declspec(dllexport) AurieStatus ModuleInitialize(AurieModule* Module, const fsys::path& ModulePath)
{
	UNREFERENCED_PARAMETER(ModulePath);

	wchar_t exe[MAX_PATH]{};
	GetModuleFileNameW(nullptr, exe, MAX_PATH);
	fsys::path dir = fsys::path(exe).parent_path() / "revengine";
	std::error_code ec;
	fsys::create_directories(dir, ec);

	{
		std::lock_guard<std::mutex> lock(g_logMutex);
		g_logPath = dir / "runtime.log";
		std::ofstream file(g_logPath, std::ios::trunc);
		file << "# revengine runtime log " << Stamp("%Y-%m-%d %H:%M:%S") << "\n";
	}

	YYTKInterface* yytk = GetInterface();
	if (!yytk)
	{
		Write("ERROR | YYToolkit tidak ditemukan");
		return AURIE_OBJECT_NOT_FOUND;
	}

	g_hookIds.reserve(kMaxTargets);
	size_t requested = 0;
	std::ifstream targets(dir / "targets.txt");
	if (!targets.is_open())
	{
		Write("CATATAN | targets: targets.txt tidak ada, hanya tanda Ctrl+Shift+M yang aktif");
	}
	else
	{
		std::string raw;
		while (std::getline(targets, raw))
		{
			std::string name = Trim(raw);
			if (name.empty() || name[0] == '#')
				continue;
			if (g_names.size() >= kMaxTargets)
			{
				Write("CATATAN | targets: batas " + std::to_string(kMaxTargets) + " target tercapai, sisanya diabaikan");
				break;
			}
			requested++;

			PVOID routine = nullptr;
			AurieStatus status = yytk->GetNamedRoutinePointer(name.c_str(), &routine);
			if (!AurieSuccess(status) || !routine)
			{
				Write("ERROR | target " + name + ": script tidak ketemu");
				continue;
			}
			CScript* script = static_cast<CScript*>(routine);
			if (!script->m_Functions || !script->m_Functions->m_ScriptFunction)
			{
				Write("ERROR | target " + name + ": fungsi script kosong");
				continue;
			}

			size_t slot = g_names.size();
			g_hookIds.push_back("RevengineGM_" + std::to_string(slot));
			status = MmCreateHook(
				Module,
				g_hookIds.back(),
				reinterpret_cast<PVOID>(script->m_Functions->m_ScriptFunction),
				reinterpret_cast<PVOID>(kHooks[slot]),
				&g_trampolines[slot]
			);
			if (!AurieSuccess(status))
			{
				g_hookIds.pop_back();
				Write("ERROR | target " + name + ": gagal memasang hook");
				continue;
			}
			g_names.push_back(name);
		}
		Write("OK | targets: " + std::to_string(g_names.size()) + " dari " + std::to_string(requested) + " target terpasang");
	}

	AurieStatus status = yytk->CreateCallback(Module, EVENT_FRAME, reinterpret_cast<PVOID>(FrameCallback), 0);
	if (!AurieSuccess(status))
		Write("ERROR | callback frame gagal (flush dan tanda tidak jalan)");

	return AURIE_SUCCESS;
}