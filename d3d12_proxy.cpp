// d3d12_proxy.cpp
//
// D3D12 proxy and shader patching hooks. See README.md and BUILD.md.
//
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <wrl/client.h>
#include <dxcapi.h>

#include <algorithm>
#include <atomic>
#include <mutex>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <regex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <cstring>
#include <cwctype>

// ---------------------------------------------------------------------------------------------
// Export forwarding via jump stubs.
// gen_exports.ps1 reads the real System32\d3d12.dll's export table and generates:
//   fwd.asm        one "jmp [g_fwd + 8*i]" stub per export, plus the g_fwd pointer table
//   fwd_names.inc  the export names, in the same order
//   exports.rsp    /EXPORT: options for the linker
// At load we fill g_fwd with GetProcAddress() on the real DLL. D3D12CreateDevice is ours.
// ---------------------------------------------------------------------------------------------
extern "C" void* g_fwd[];
#include "fwd_names.inc"   // kFwdNames[] (nullptr = nameless export) and kFwdOrds[]

// ---------------------------------------------------------------------------------------------
// Config / logging
// ---------------------------------------------------------------------------------------------
static HMODULE g_self;
static wchar_t g_iniPath[MAX_PATH];
static wchar_t g_logPath[MAX_PATH];
static SRWLOCK g_logLock = SRWLOCK_INIT;

static struct Config {
    int installHooks = 1;      // 0 = no hooking at all: proxy only forwards D3D12CreateDevice (diagnostic)
    int dump = 0;              // save matching pixel shaders for troubleshooting
    int replace = 1;           // substitute d3d12_proxy_replace\<hash>.dxil where such a file exists
    int autoPatch = 1;         // if no replacement exists, patch SV_ShadingRate to 1x1 on first use
    int cachePatches = 1;      // persist auto-patched shaders under their original hash for later launches
    int hookLibraries = 1;     // also intercept ID3D12PipelineLibrary loads
    int hookStreams = 1;       // also intercept ID3D12Device2::CreatePipelineState (stream form)
    int allowUnsigned = 0;     // enable D3D12 experimental shader models (accepts unsigned DXIL; needs Developer Mode)
    int audit = 0;             // write d3d12_proxy_audit.txt: features shaders need, refused pipelines, caps queries
    int dred = 0;              // on GPU device removal, log the reason, the GPU work in flight and any page fault
    int syncTiles = 0;         // experiment: tile mappings never overlap GPU work of other queues (1 = GPU waits, 2 = CPU waits)
    int serializeQueues = 0;   // experiment: no two command queues run at the same time (CPU waits); overrides syncTiles
    int hideCaps = 0;          // experiment: kHide* bits, capabilities reported to the game as missing
} g_cfg;

static void Log(const char* fmt, ...) {
    char buf[700];
    va_list a;
    va_start(a, fmt);
    vsnprintf(buf, sizeof buf, fmt, a);
    va_end(a);
    OutputDebugStringA("[d3d12_proxy] ");
    OutputDebugStringA(buf);
    OutputDebugStringA("\n");
    AcquireSRWLockExclusive(&g_logLock);
    FILE* f = _wfopen(g_logPath, L"a");
    if (f) {
        fprintf(f, "%s\n", buf);
        fclose(f);
    }
    ReleaseSRWLockExclusive(&g_logLock);
}

static void ModuleOf(const void* addr, wchar_t* out, size_t n) {
    HMODULE mod = nullptr;
    out[0] = 0;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCWSTR)addr, &mod) && mod) {
        wchar_t full[MAX_PATH];
        GetModuleFileNameW(mod, full, MAX_PATH);
        const wchar_t* base = wcsrchr(full, L'\\');
        swprintf(out, n, L"%ls+0x%llx", base ? base + 1 : full, (unsigned long long)((const char*)addr - (const char*)mod));
    } else {
        wcscpy_s(out, n, L"(no module)");
    }
}

// Breadcrumb: which of our hooks the current thread is inside (shown in crash log).
static thread_local const char* t_where = "";
struct Crumb {
    const char* prev;
    explicit Crumb(const char* w) : prev(t_where) { t_where = w; }
    ~Crumb() { t_where = prev; }
};
#define FIRST(tag) do { static std::atomic<bool> f_{false}; if (!f_.exchange(true)) Log("first call: %s", tag); } while (0)

static void DumpDredIfRemoved();

static LONG CALLBACK CrashLogger(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != 0xC0000409 && code != EXCEPTION_ILLEGAL_INSTRUCTION &&
        code != EXCEPTION_PRIV_INSTRUCTION)
        return EXCEPTION_CONTINUE_SEARCH;
    static std::atomic<int> n{0};
    if (n.fetch_add(1) >= 6) return EXCEPTION_CONTINUE_SEARCH;
    const CONTEXT* c = ep->ContextRecord;
    wchar_t m1[MAX_PATH + 40], m2[MAX_PATH + 40];
    ModuleOf((void*)c->Rip, m1, MAX_PATH + 40);
    void* ret = nullptr;
    SIZE_T got = 0;
    ReadProcessMemory(GetCurrentProcess(), (void*)c->Rsp, &ret, sizeof ret, &got);
    ModuleOf(ret, m2, MAX_PATH + 40);
    Log("EXCEPTION 0x%08lx rip=%p [%ls] rsp=%p [rsp]=%p [%ls] info0=%llu info1=%p inside_hook='%s'", (unsigned long)code,
        (void*)c->Rip, m1, (void*)c->Rsp, ret, m2, (unsigned long long)ep->ExceptionRecord->ExceptionInformation[0],
        (void*)ep->ExceptionRecord->ExceptionInformation[1], t_where);
    // A crash right after a GPU loss can kill the process before the removal callback runs.
    if (g_cfg.dred) DumpDredIfRemoved();
    return EXCEPTION_CONTINUE_SEARCH;
}

// ---------------------------------------------------------------------------------------------
// Vtable patching with per-vtable originals
// ---------------------------------------------------------------------------------------------
// The originals of one vtable slot, by vtable. Game 6.498 records into thousands of heap copies of
// the command-list vtable, made after our patch: their draw slots point straight into the driver,
// the others still hold our hooks. So the map is an open-addressing hash on the vtable address,
// filled by Patch (the runtime's vtables) and PatchCopy (the copies). Entries are never removed: a
// freed copy's address may come back as a new copy, which PatchCopy patches again and updates.
// Direct and compute lists may be different runtime classes, so command-list originals are also kept
// per list type (as in Juranec's crash-fix-test branch). A vtable missing from the map is a copy
// holding our hook: it gets the original of its list type (command lists) or the one original all
// the vtables Patch saw share (other objects). Failing that, whatever the slot holds is called if it
// is not our hook (as in that branch); only then is the call dropped.
struct OrigMap {
    static const unsigned kCap = 16384;   // power of two
    struct E { std::atomic<void**> vt; std::atomic<void*> fn; } e[kCap];   // maps are static: zeroed
    std::atomic<int> n{0};
    void* runtimeFn = nullptr;            // the original Patch found, if all its vtables agree
    bool runtimeSplit = false;            // the vtables Patch saw have different originals
    bool lists = false;                   // a command-list slot: originals per list type below
    void* typeFn[5] = {};                 // per D3D12_COMMAND_LIST_TYPE: the class's original
    bool typeSplit[5] = {};               // that type met two different originals
    int slot = 0;                         // the slot and our hook in it, set by the first Patch
    void* hook = nullptr;
    void* TypeOrig(int t) const { return t >= 0 && t < 5 && !typeSplit[t] ? typeFn[t] : nullptr; }
    mutable std::atomic<long long> copies{0}, dropped{0};
    static unsigned Home(void** vt) { return (unsigned)(((uintptr_t)vt >> 3) * 0x9E3779B97F4A7C15ull >> 40) & (kCap - 1); }
    const E* Lookup(void** vt) const {
        for (unsigned i = Home(vt), k = 0; k < kCap; i = (i + 1) & (kCap - 1), k++) {
            void** v = e[i].vt.load(std::memory_order_acquire);
            if (v == vt) return &e[i];
            if (!v) return nullptr;
        }
        return nullptr;
    }
    // Under g_patchLock. False when the map is full.
    bool Store(void** vt, void* fn) {
        const E* f = Lookup(vt);
        if (f) { const_cast<E*>(f)->fn.store(fn, std::memory_order_release); return true; }
        if ((unsigned)n.load() >= kCap * 3 / 4) return false;
        unsigned i = Home(vt);
        while (e[i].vt.load(std::memory_order_relaxed)) i = (i + 1) & (kCap - 1);
        e[i].fn.store(fn, std::memory_order_relaxed);
        e[i].vt.store(vt, std::memory_order_release);   // publish the original before patching
        n.fetch_add(1);
        return true;
    }
    void* Find(const void* obj) const {
        void** vt = *(void***)obj;
        if (const E* f = Lookup(vt)) return f->fn.load(std::memory_order_acquire);
        void* fn = lists ? TypeOrig((int)((ID3D12CommandList*)obj)->GetType()) : runtimeSplit ? nullptr : runtimeFn;
        if (!fn && hook && vt[slot] != hook) fn = vt[slot];
        long long k = ++(fn ? copies : dropped);
        if (k == 1 || k % 1000000 == 0)
            Log(fn ? "OrigMap: copied vtable %p, original %p used (%lld calls)"
                   : "OrigMap: unknown vtable %p, no single original %p, call dropped (%lld calls)",
                (void*)vt, fn, k);
        return fn;
    }
};

static SRWLOCK g_patchLock = SRWLOCK_INIT;

// Under g_patchLock: the original of a command-list class of this type.
static void NoteTypeOrig(OrigMap& m, int type, void* fn) {
    if (type < 0 || type >= 5 || !fn) return;
    m.lists = true;
    if (!m.typeFn[type]) m.typeFn[type] = fn;
    else if (m.typeFn[type] != fn) m.typeSplit[type] = true;
}

// type: the D3D12_COMMAND_LIST_TYPE of a command-list class vtable, -1 for other objects.
static bool Patch(void** vt, int idx, void* hook, OrigMap& m, int type = -1) {
    if (type < 0 && m.Lookup(vt)) return true;   // fast path: already patched
    bool ok = true;
    AcquireSRWLockExclusive(&g_patchLock);
    if (const OrigMap::E* f = m.Lookup(vt)) {
        NoteTypeOrig(m, type, f->fn.load());       // two list types sharing one class
    } else {
        void* fn = vt[idx];
        if (fn == hook || !m.Store(vt, fn)) {
            ok = false;
        } else {
            if (!m.runtimeFn) m.runtimeFn = fn;
            else if (m.runtimeFn != fn) m.runtimeSplit = true;
            NoteTypeOrig(m, type, fn);
            if (!m.hook) { m.slot = idx; m.hook = hook; }
            DWORD old;
            VirtualProtect(&vt[idx], sizeof(void*), PAGE_READWRITE, &old);
            vt[idx] = hook;
            VirtualProtect(&vt[idx], sizeof(void*), old, &old);
            wchar_t mod[MAX_PATH + 40];
            ModuleOf(fn, mod, MAX_PATH + 40);
            Log("patched vtable %p slot %d, original %p [%ls]", (void*)vt, idx, fn, mod);
        }
    }
    ReleaseSRWLockExclusive(&g_patchLock);
    return ok;
}

// Patches one slot of a copied vtable (see OrigMap), whatever it holds unless it is our hook. A slot
// already holding our hook gets the original of its list type's class, so Find needs no fallback.
static void PatchCopy(void** vt, int idx, void* hook, OrigMap& m, int type) {
    if (vt[idx] == hook) {
        if (m.Lookup(vt)) return;
        AcquireSRWLockExclusive(&g_patchLock);
        void* fn = m.TypeOrig(type);
        if (fn && !m.Lookup(vt)) m.Store(vt, fn);
        ReleaseSRWLockExclusive(&g_patchLock);
        return;
    }
    AcquireSRWLockExclusive(&g_patchLock);
    void* fn = vt[idx];
    bool stored = fn != hook && m.Store(vt, fn);
    if (stored) {
        DWORD old;
        VirtualProtect(&vt[idx], sizeof(void*), PAGE_READWRITE, &old);
        vt[idx] = hook;
        VirtualProtect(&vt[idx], sizeof(void*), old, &old);
    }
    ReleaseSRWLockExclusive(&g_patchLock);
    static std::atomic<bool> logged[64], full[64];
    if (stored && !logged[idx].exchange(true)) {
        wchar_t mod[MAX_PATH + 40];
        ModuleOf(fn, mod, MAX_PATH + 40);
        Log("patched copied vtable %p slot %d, original %p [%ls]", (void*)vt, idx, fn, mod);
    }
    if (!stored && fn != hook && !full[idx].exchange(true))
        Log("PatchCopy: map full for slot %d, copied vtable %p left as is", idx, (void*)vt);
}

// vtable slots (from d3d12.h interface order)
static const int kDev_CreateGraphicsPipelineState = 10;   // ID3D12Device
static const int kDev_CreateComputePipelineState = 11;    // ID3D12Device
static const int kDev_CheckFeatureSupport = 13;           // ID3D12Device
static const int kDev_CreatePipelineLibrary = 44;        // ID3D12Device1 and newer
static const int kDev_CreatePipelineState = 47;           // ID3D12Device2 and newer
static const int kLib_LoadGraphicsPipeline = 9;           // ID3D12PipelineLibrary
static const int kLib_LoadPipeline = 13;                  // ID3D12PipelineLibrary1

static OrigMap g_mCreateGPS, g_mCreateLib, g_mCreatePS, g_mLoadGPS, g_mLoadPipeline, g_mCreateCPS, g_mCheckFS;

// IIDs of ID3D12Device1..10 (unknown/unsupported ones just fail QueryInterface).
static const GUID kDeviceIIDs[] = {
{0x77acce80, 0x638e, 0x4e65, {0x88, 0x95, 0xc1, 0xf2, 0x33, 0x86, 0x86, 0x3e}},
    {0x30baa41e, 0xb15b, 0x475c, {0xa0, 0xbb, 0x1a, 0xf5, 0xc5, 0xb6, 0x43, 0x28}},
    {0x81dadc15, 0x2bad, 0x4392, {0x93, 0xc5, 0x10, 0x13, 0x45, 0xc4, 0xaa, 0x98}},
    {0xe865df17, 0xa9ee, 0x46f9, {0xa4, 0x63, 0x30, 0x98, 0x31, 0x5a, 0xa2, 0xe5}},
    {0x8b4f173b, 0x2fea, 0x4b80, {0x8f, 0x58, 0x43, 0x07, 0x19, 0x1a, 0xb9, 0x5d}},
    {0xc70b221b, 0x40e4, 0x4a17, {0x89, 0xaf, 0x02, 0x5a, 0x00, 0x27, 0xa2, 0xb4}},
    {0x5c014b53, 0x68a1, 0x4b9b, {0x8b, 0xd1, 0xdd, 0x60, 0x46, 0xb9, 0x35, 0x8b}},
    {0x9218e6bb, 0xf944, 0x4f7e, {0xa7, 0x5c, 0xb4, 0xba, 0x60, 0xf6, 0xd4, 0xd2}},
    {0x4c80e962, 0xf032, 0x4f60, {0xbc, 0x9e, 0xeb, 0xc2, 0xcf, 0xa1, 0xd8, 0x3c}},
    {0x517f8718, 0xaa66, 0x49f9, {0xb0, 0x2b, 0xa7, 0xab, 0x89, 0xc0, 0x60, 0x12}}
};
static const GUID kIID_PipelineLibrary = {0xc64226a8, 0x9201, 0x46af, {0xb4, 0xcc, 0x53, 0xfb, 0x9f, 0xf7, 0x41, 0x4f}};   // ID3D12PipelineLibrary
static const GUID kIID_PipelineLibrary1 = {0x80eabf42, 0x2568, 0x4e5e, {0xbd, 0x82, 0xc3, 0x7f, 0x86, 0x96, 0x1d, 0xc3}};
static const GUID kExperimentalShaderModels = {0x76f5573e, 0xf13a, 0x40f5, {0xb2, 0x97, 0x81, 0xce, 0x9e, 0x18, 0x93, 0x3f}};

// ---------------------------------------------------------------------------------------------
// Shader registry: identify shaders that read SV_ShadingRate, dump them, find replacements
// ---------------------------------------------------------------------------------------------
struct ShaderInfo {
    bool usesRate = false;
    std::vector<uint8_t> repl;   // empty = no replacement
};
static SRWLOCK g_shLock = SRWLOCK_INIT;
static SRWLOCK g_shaderBuildLock = SRWLOCK_INIT;
static SRWLOCK g_dxcInitLock = SRWLOCK_INIT;
static SRWLOCK g_dxcCallLock = SRWLOCK_INIT;
static std::unordered_map<std::string, ShaderInfo> g_shaders;   // key: 32 hex chars of the container hash
static wchar_t g_dumpDir[MAX_PATH], g_replDir[MAX_PATH];
static std::atomic<long> g_nReplaced{0};

using Microsoft::WRL::ComPtr;
static HMODULE g_dxcModule = nullptr;
static DxcCreateInstanceProc g_dxcCreate = nullptr;
static IDxcUtils* g_dxcUtils = nullptr;
static IDxcCompiler* g_dxcCompiler = nullptr;
static IDxcAssembler* g_dxcAssembler = nullptr;
static IDxcValidator* g_dxcValidator = nullptr;
static bool g_dxcInitAttempted = false;
static bool g_dxcReady = false;

// Load DXC from beside d3d12.dll. The proxy is often loaded by the game before the
// current directory is stable, so don't rely on a relative LoadLibrary search.
static bool EnsureDxc() {
    AcquireSRWLockExclusive(&g_dxcInitLock);
    if (g_dxcInitAttempted) {
        bool ready = g_dxcReady;
        ReleaseSRWLockExclusive(&g_dxcInitLock);
        return ready;
    }
    g_dxcInitAttempted = true;

    wchar_t dir[MAX_PATH];
    GetModuleFileNameW(g_self, dir, MAX_PATH);
    wchar_t* slash = wcsrchr(dir, L'\\');
    if (slash) slash[1] = 0;
    wchar_t dxcPath[MAX_PATH];
    swprintf(dxcPath, MAX_PATH, L"%lsdxcompiler.dll", dir);
    g_dxcModule = LoadLibraryExW(dxcPath, nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    if (!g_dxcModule) {
        Log("AutoPatch: couldn't load %ls (error %lu)", dxcPath, GetLastError());
        ReleaseSRWLockExclusive(&g_dxcInitLock);
        return false;
    }
    g_dxcCreate = (DxcCreateInstanceProc)GetProcAddress(g_dxcModule, "DxcCreateInstance");
    HRESULT hr = g_dxcCreate ? g_dxcCreate(CLSID_DxcUtils, IID_PPV_ARGS(&g_dxcUtils)) : E_FAIL;
    if (SUCCEEDED(hr)) hr = g_dxcCreate(CLSID_DxcCompiler, IID_PPV_ARGS(&g_dxcCompiler));
    if (SUCCEEDED(hr)) hr = g_dxcCreate(CLSID_DxcAssembler, IID_PPV_ARGS(&g_dxcAssembler));
    if (SUCCEEDED(hr)) hr = g_dxcCreate(CLSID_DxcValidator, IID_PPV_ARGS(&g_dxcValidator));
    if (FAILED(hr)) {
        Log("AutoPatch: DXC initialization failed (0x%08lx); ensure dxcompiler.dll and dxil.dll are beside d3d12.dll",
            (unsigned long)hr);
        ReleaseSRWLockExclusive(&g_dxcInitLock);
        return false;
    }
    g_dxcReady = true;
    Log("AutoPatch: DXC initialized from %ls", dxcPath);
    ReleaseSRWLockExclusive(&g_dxcInitLock);
    return true;
}

static void PrintDxcErrors(IDxcOperationResult* r, const char* what) {
    ComPtr<IDxcBlobEncoding> err;
    ComPtr<IDxcBlobUtf8> err8;
    if (r && SUCCEEDED(r->GetErrorBuffer(&err)) && err && err->GetBufferSize()) {
        Log("AutoPatch %s: %.*s", what, (int)err->GetBufferSize(), (const char*)err->GetBufferPointer());
    }
}

// Rewrite every load of the SV_ShadingRate signature input to the defined 1x1
// value (0), then assemble and validate/sign the DXIL container in memory.
static bool PatchShadingRateInput(const uint8_t* bytes, size_t size, std::vector<uint8_t>& patched,
                                  std::string& why) {
    if (!EnsureDxc()) { why = "DXC unavailable"; return false; }
    if (!bytes || size < 36 || size > (64u << 20) || size > UINT32_MAX || memcmp(bytes, "DXBC", 4) != 0) {
        why = "invalid DXIL container";
        return false;
    }

    AcquireSRWLockExclusive(&g_dxcCallLock);

    ComPtr<IDxcBlobEncoding> input, disassembly;
    HRESULT hr = g_dxcUtils->CreateBlob(bytes, (UINT32)size, DXC_CP_ACP, &input);
    if (SUCCEEDED(hr)) hr = g_dxcCompiler->Disassemble(input.Get(), &disassembly);
    if (FAILED(hr) || !disassembly) {
        ReleaseSRWLockExclusive(&g_dxcCallLock);
        why = "DXIL disassembly failed";
        return false;
    }

    std::string text((const char*)disassembly->GetBufferPointer(), disassembly->GetBufferSize());
    while (!text.empty() && text.back() == '\0') text.pop_back();
    std::smatch signature;
    static const std::regex signaturePattern(R"(!\{i32 (\d+), !"SV_ShadingRate")");
    if (!std::regex_search(text, signature, signaturePattern)) {
        ReleaseSRWLockExclusive(&g_dxcCallLock);
        why = "SV_ShadingRate signature not found";
        return false;
    }

    const std::string id = signature[1].str();
    const std::regex loadPattern("^(\\s*)(%[A-Za-z0-9_.]+) = call i32 @dx\\.op\\.loadInput\\.i32\\(i32 4, i32 " + id +
        ", i32 \\d+, i8 \\d+, i32 [^)]*\\).*$");
    std::istringstream inputLines(text);
    std::vector<std::string> lines;
    std::string line;
    int replaced = 0;
    bool otherI32Loads = false;
    while (std::getline(inputLines, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::smatch match;
        if (std::regex_match(line, match, loadPattern)) {
            lines.push_back(match[1].str() + match[2].str() + " = add i32 0, 0");
            ++replaced;
        } else {
            if (line.find("call i32 @dx.op.loadInput.i32(") != std::string::npos) otherI32Loads = true;
            lines.push_back(line);
        }
    }
    if (!replaced) {
        ReleaseSRWLockExclusive(&g_dxcCallLock);
        why = "no SV_ShadingRate loads found";
        return false;
    }

    std::ostringstream patchedText;
    for (const std::string& l : lines) {
        if (!otherI32Loads && l.rfind("declare i32 @dx.op.loadInput.i32(", 0) == 0) continue;
        patchedText << l << "\n";
    }
    const std::string assembledText = patchedText.str();
    ComPtr<IDxcBlobEncoding> textBlob;
    ComPtr<IDxcOperationResult> asmResult;
    hr = g_dxcUtils->CreateBlob(assembledText.data(), (UINT32)assembledText.size(), DXC_CP_UTF8, &textBlob);
    if (SUCCEEDED(hr)) hr = g_dxcAssembler->AssembleToContainer(textBlob.Get(), &asmResult);
    HRESULT status = E_FAIL;
    if (SUCCEEDED(hr) && asmResult) asmResult->GetStatus(&status);
    if (FAILED(hr) || FAILED(status) || !asmResult) {
        PrintDxcErrors(asmResult.Get(), "assembly failed");
        ReleaseSRWLockExclusive(&g_dxcCallLock);
        why = "DXIL assembly failed";
        return false;
    }

    ComPtr<IDxcBlob> container;
    hr = asmResult->GetResult(&container);
    if (FAILED(hr) || !container || !container->GetBufferSize()) {
        ReleaseSRWLockExclusive(&g_dxcCallLock);
        why = "DXC returned no assembled container";
        return false;
    }

    ComPtr<IDxcOperationResult> validation;
    hr = g_dxcValidator->Validate(container.Get(), DxcValidatorFlags_InPlaceEdit, &validation);
    status = E_FAIL;
    if (SUCCEEDED(hr) && validation) validation->GetStatus(&status);
    if (FAILED(hr) || FAILED(status) || !validation) {
        PrintDxcErrors(validation.Get(), "validation failed");
        ReleaseSRWLockExclusive(&g_dxcCallLock);
        why = "DXIL validation/signing failed";
        return false;
    }
    ComPtr<IDxcBlob> signedContainer;
    hr = validation->GetResult(&signedContainer);
    if (FAILED(hr) || !signedContainer || !signedContainer->GetBufferSize()) {
        ReleaseSRWLockExclusive(&g_dxcCallLock);
        why = "DXC returned no signed container";
        return false;
    }
    const uint8_t* first = (const uint8_t*)signedContainer->GetBufferPointer();
    if (signedContainer->GetBufferSize() < 36 || memcmp(first, "DXBC", 4) != 0) {
        ReleaseSRWLockExclusive(&g_dxcCallLock);
        why = "DXC produced an invalid container";
        return false;
    }
    patched.assign(first, first + signedContainer->GetBufferSize());
    ReleaseSRWLockExclusive(&g_dxcCallLock);
    Log("AutoPatch: replaced %d SV_ShadingRate load(s) with 1x1", replaced);
    return true;
}

static bool IsReadable(const void* p, size_t n) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!p || !VirtualQuery(p, &mbi, sizeof mbi)) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) return false;
    size_t avail = (const char*)mbi.BaseAddress + mbi.RegionSize - (const char*)p;
    return avail >= n;
}

static bool Contains(const uint8_t* h, size_t n, const char* pat, size_t m) {
    if (n < m) return false;
    const uint8_t* end = h + (n - m + 1);
    while (h < end) {
        h = (const uint8_t*)memchr(h, (unsigned char)pat[0], (size_t)(end - h));
        if (!h) return false;
        if (!memcmp(h, pat, m)) return true;
        h++;
    }
    return false;
}

static void WriteNewFile(const wchar_t* path, const void* data, size_t n) {
    HANDLE f = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;     // already exists (or cannot write): leave it alone
    DWORD wr = 0;
    WriteFile(f, data, (DWORD)n, &wr, nullptr);
    CloseHandle(f);
}

static bool ReadWholeFile(const wchar_t* path, std::vector<uint8_t>& out) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz;
    bool ok = false;
    if (GetFileSizeEx(f, &sz) && sz.QuadPart > 0 && sz.QuadPart < (64 << 20)) {
        out.resize((size_t)sz.QuadPart);
        DWORD rd = 0;
        ok = ReadFile(f, out.data(), (DWORD)out.size(), &rd, nullptr) && rd == out.size();
        if (!ok) out.clear();
    }
    CloseHandle(f);
    return ok;
}

// 32 hex chars of the DXIL container hash (bytes 4..19), used as the shader's identity.
static void HashHex(const uint8_t* b, char out[33]) {
    for (int i = 0; i < 16; i++) snprintf(out + 2 * i, 3, "%02x", b[4 + i]);
}

// Returns the replacement bytes for this pixel shader, or nullptr to leave it alone.
static const std::vector<uint8_t>* LookupReplacement(const D3D12_SHADER_BYTECODE& ps) {
    if (!g_cfg.dump && !g_cfg.replace && !g_cfg.autoPatch) return nullptr;
    if (!ps.pShaderBytecode || ps.BytecodeLength < 36) return nullptr;
    const uint8_t* b = (const uint8_t*)ps.pShaderBytecode;
    if (!IsReadable(b, 36) || memcmp(b, "DXBC", 4) != 0) return nullptr;
    char hex[33];
    HashHex(b, hex);
    std::string key(hex, 32);

    AcquireSRWLockShared(&g_shLock);
    auto it = g_shaders.find(key);
    if (it != g_shaders.end()) {
        const std::vector<uint8_t>* r = it->second.repl.empty() ? nullptr : &it->second.repl;
        ReleaseSRWLockShared(&g_shLock);
        return r;
    }
    ReleaseSRWLockShared(&g_shLock);

    // Serialize cache misses so the same shader isn't dumped/patched multiple
    // times if pipeline creation happens concurrently on several game threads.
    AcquireSRWLockExclusive(&g_shaderBuildLock);
    AcquireSRWLockShared(&g_shLock);
    it = g_shaders.find(key);
    if (it != g_shaders.end()) {
        const std::vector<uint8_t>* r = it->second.repl.empty() ? nullptr : &it->second.repl;
        ReleaseSRWLockShared(&g_shLock);
        ReleaseSRWLockExclusive(&g_shaderBuildLock);
        return r;
    }
    ReleaseSRWLockShared(&g_shLock);

    // First time we see this shader: analyse it.
    ShaderInfo info;
    info.usesRate = Contains(b, ps.BytecodeLength, "SV_ShadingRate", 14);
    if (info.usesRate) {
        wchar_t wname[40];
        swprintf(wname, 40, L"%hs.dxil", hex);
        wchar_t path[MAX_PATH];
        if (g_cfg.dump) {
            swprintf(path, MAX_PATH, L"%ls%ls", g_dumpDir, wname);
            WriteNewFile(path, b, ps.BytecodeLength);
        }
        if (g_cfg.replace || (g_cfg.autoPatch && g_cfg.cachePatches)) {
            swprintf(path, MAX_PATH, L"%ls%ls", g_replDir, wname);
            ReadWholeFile(path, info.repl);
        }
        if (info.repl.empty() && g_cfg.autoPatch) {
            std::string why;
            if (PatchShadingRateInput(b, ps.BytecodeLength, info.repl, why)) {
                if (g_cfg.cachePatches) {
                    swprintf(path, MAX_PATH, L"%ls%ls", g_replDir, wname);
                    WriteNewFile(path, info.repl.data(), info.repl.size());
                }
                Log("pixel shader %s auto-patched and cached=%d", hex, g_cfg.cachePatches);
            } else {
                Log("pixel shader %s AutoPatch skipped: %s", hex, why.c_str());
            }
        }
        Log("pixel shader %s (%zu bytes) reads SV_ShadingRate; dumped=%d, replacement %s", hex,
            (size_t)ps.BytecodeLength, g_cfg.dump, info.repl.empty() ? "not available" : "FOUND");
    }
    AcquireSRWLockExclusive(&g_shLock);
    auto ins = g_shaders.emplace(key, std::move(info));
    const std::vector<uint8_t>* r = ins.first->second.repl.empty() ? nullptr : &ins.first->second.repl;
    ReleaseSRWLockExclusive(&g_shLock);
    ReleaseSRWLockExclusive(&g_shaderBuildLock);
    return r;
}

static void NoteReplaced(const char* where, const std::vector<uint8_t>& r) {
    long c = g_nReplaced.fetch_add(1) + 1;
    if (c <= 5 || c == 10 || c == 100 || c == 1000)
        Log("replaced pixel shader via %s (count=%ld, new size %zu)", where, c, r.size());
}

// ---------------------------------------------------------------------------------------------
// Audit (Audit=1): which optional GPU features the game's shaders need, which of them this GPU
// lacks, which pipelines the driver refuses, and what the game asks CheckFeatureSupport.
// Everything is aggregated per distinct shader and written to d3d12_proxy_audit.txt, which is
// rewritten as it grows; the main log only gets the caps line and the first refused pipelines.
// ---------------------------------------------------------------------------------------------
enum { kVS, kPS, kDS, kHS, kGS, kCS, kAS, kMS, kStageCount };
static const char* const kStageNames[kStageCount] = {"VS", "PS", "DS", "HS", "GS", "CS", "AS", "MS"};
struct PipeShaders {
    D3D12_SHADER_BYTECODE s[kStageCount] = {};
    std::string state;   // fixed-function state, for the DRED draw records (Dred=1)
};

// Bits of the DXIL container's SFI0 part (D3D_SHADER_REQUIRES_* in d3dcommon.h), by bit position.
static const char* const kFlagNames[] = {
    "Doubles", "EarlyDepthStencil", "UAVsAtEveryStage", "64UAVs", "MinimumPrecision", "11_1_DoubleExtensions",
    "11_1_ShaderExtensions", "Level9ComparisonFiltering", "TiledResources", "StencilRef", "InnerCoverage",
    "TypedUAVLoadAdditionalFormats", "ROVs", "ViewportAndRTArrayIndexFromAnyShader", "WaveOps", "Int64Ops",
    "ViewID", "Barycentrics", "Native16BitOps", "ShadingRate", "Raytracing_Tier_1_1", "SamplerFeedback",
    "AtomicInt64OnTypedResource", "AtomicInt64OnGroupShared", "DerivativesInMeshAndAmpShaders",
    "ResourceDescriptorHeapIndexing", "SamplerDescriptorHeapIndexing", "WaveMMA",
    "AtomicInt64OnDescriptorHeapResource", "AdvancedTextureOps", "WriteableMSAATextures", "SampleCmpGradientOrBias",
    "ExtendedCommandInfo"};
static const int kFlagCount = (int)(sizeof(kFlagNames) / sizeof(kFlagNames[0]));
// System values worth spotting by name, whether or not an SFI0 bit or a runtime check covers them.
static const char* const kSemantics[] = {"SV_ShadingRate", "SV_Barycentrics", "SV_InnerCoverage",
                                         "SV_StencilRef", "SV_ViewID", "SV_CullPrimitive"};
static const int kSemCount = (int)(sizeof(kSemantics) / sizeof(kSemantics[0]));

struct AuditShader { uint64_t flags; uint32_t sem; uint32_t stages; };
struct AuditCounter { long shaders = 0; long refused = 0; std::vector<std::string> samples; };
static const size_t kMaxListed = 200, kSamples = 3;
static SRWLOCK g_auditLock = SRWLOCK_INIT;
static wchar_t g_auditPath[MAX_PATH];
static std::unordered_map<std::string, AuditShader> g_auditShaders;   // key: container hash
static AuditCounter g_flagCount[64], g_semCount[kSemCount];
static int g_capSupported[64];                                         // 1 yes, 0 no, -1 unknown
static std::string g_capsLine = "(not queried)";
static std::unordered_set<std::string> g_refusedSeen;
static std::vector<std::string> g_refused, g_queries;
static std::unordered_set<std::string> g_querySeen;
static long g_pipelineCalls = 0, g_refusedCalls = 0;
static size_t g_reportedShaders = 0;
static thread_local bool t_internal = false;   // our own CheckFeatureSupport calls: not the game's

static std::string Hex(const void* p, size_t n) {
    std::string s(n * 2, '0');
    for (size_t i = 0; i < n; i++) snprintf(&s[2 * i], 3, "%02x", ((const uint8_t*)p)[i]);
    return s;
}

// Reads the 64-bit feature flags from the container's SFI0 part (0 if absent).
static uint64_t ReadShaderFlags(const uint8_t* b, size_t n) {
    if (n < 32) return 0;
    uint32_t parts = *(const uint32_t*)(b + 28);
    if (parts > 64 || 32 + 4ull * parts > n) return 0;
    for (uint32_t i = 0; i < parts; i++) {
        uint32_t off = *(const uint32_t*)(b + 32 + 4 * i);
        if ((size_t)off + 16 > n || memcmp(b + off, "SFI0", 4) != 0) continue;
        if (*(const uint32_t*)(b + off + 4) < 8) return 0;
        uint64_t f;
        memcpy(&f, b + off + 8, 8);
        return f;
    }
    return 0;
}

static std::string FeatureList(uint64_t flags, uint32_t sem) {
    std::string s;
    for (int i = 0; i < 64; i++) {
        if (!(flags >> i & 1) || i == 1) continue;   // EarlyDepthStencil is an attribute, not a requirement
        char bit[16];
        snprintf(bit, sizeof bit, "bit%d", i);
        s += " ";
        s += i < kFlagCount ? kFlagNames[i] : bit;
        if (g_capSupported[i] == 0) s += "(NO)";
    }
    for (int i = 0; i < kSemCount; i++)
        if (sem >> i & 1) { s += " "; s += kSemantics[i]; }
    return s.empty() ? " (nothing optional)" : s;
}

static void AddSample(AuditCounter& c, const std::string& hash) {
    c.shaders++;
    if (c.samples.size() < kSamples) c.samples.push_back(hash);
}

// Registers a shader the first time it is seen. Caller holds g_auditLock exclusively.
static const AuditShader* AuditShaderLocked(const D3D12_SHADER_BYTECODE& bc, int stage, std::string& hash) {
    if (!bc.pShaderBytecode || bc.BytecodeLength < 36 || bc.BytecodeLength > (64u << 20)) return nullptr;
    const uint8_t* b = (const uint8_t*)bc.pShaderBytecode;
    if (!IsReadable(b, bc.BytecodeLength) || memcmp(b, "DXBC", 4) != 0) return nullptr;
    char hex[33];
    HashHex(b, hex);
    hash.assign(hex, 32);
    auto it = g_auditShaders.find(hash);
    if (it != g_auditShaders.end()) {
        it->second.stages |= 1u << stage;
        return &it->second;
    }
    AuditShader s = {ReadShaderFlags(b, bc.BytecodeLength), 0, 1u << stage};
    for (int i = 0; i < kSemCount; i++)
        if (Contains(b, bc.BytecodeLength, kSemantics[i], strlen(kSemantics[i]))) s.sem |= 1u << i;
    for (int i = 0; i < 64; i++)
        if (s.flags >> i & 1) AddSample(g_flagCount[i], hash);
    for (int i = 0; i < kSemCount; i++)
        if (s.sem >> i & 1) AddSample(g_semCount[i], hash);
    return &g_auditShaders.emplace(hash, s).first->second;   // element pointers survive rehashing
}

static void WriteCounterRow(std::ostringstream& o, const char* gpu, const AuditCounter& c, const char* name,
                            bool missing) {
    char row[160];
    snprintf(row, sizeof row, "%-4s %8ld %8ld  %-40s", gpu, c.shaders, c.refused, name);
    o << row;
    for (const std::string& h : c.samples) o << " " << h;
    if (missing) o << "   <-- not supported by this GPU";
    o << "\n";
}

// Caller holds g_auditLock (or the process is exiting).
static void WriteAuditReportLocked() {
    if (!g_auditPath[0]) return;
    g_reportedShaders = g_auditShaders.size();
    std::ostringstream o;
    o << "d3d12_proxy audit\n"
      << "distinct shaders: " << g_auditShaders.size() << ", pipeline calls: " << g_pipelineCalls
      << ", refused calls: " << g_refusedCalls << " (" << g_refused.size() << " distinct listed)\n"
      << "GPU: " << g_capsLine << "\n\n"
      << "== Shader features (SFI0 flags) ==\n"
      << "GPU   shaders  refused  feature                                  example hashes\n";
    for (int i = 0; i < 64; i++) {
        const AuditCounter& c = g_flagCount[i];
        if (!c.shaders) continue;
        char bit[16];
        snprintf(bit, sizeof bit, "bit%d", i);
        int cap = g_capSupported[i];
        WriteCounterRow(o, cap == 1 ? "yes" : cap == 0 ? "NO" : "?", c, i < kFlagCount ? kFlagNames[i] : bit,
                        cap == 0);
    }
    o << "\n== System values found by name ==\n"
      << "      shaders  refused  semantic\n";
    for (int i = 0; i < kSemCount; i++)
        if (g_semCount[i].shaders) WriteCounterRow(o, "", g_semCount[i], kSemantics[i], false);
    o << "\n== Refused pipelines (distinct, first " << kMaxListed << ") ==\n";
    for (const std::string& l : g_refused) o << l << "\n";
    o << "\n== CheckFeatureSupport calls by the game (distinct, first " << kMaxListed << ") ==\n";
    for (const std::string& l : g_queries) o << l << "\n";

    const std::string text = o.str();
    wchar_t tmp[MAX_PATH];
    swprintf(tmp, MAX_PATH, L"%ls.tmp", g_auditPath);
    HANDLE f = CreateFileW(tmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    BOOL ok = WriteFile(f, text.data(), (DWORD)text.size(), &wr, nullptr) && wr == text.size();
    CloseHandle(f);
    if (ok) MoveFileExW(tmp, g_auditPath, MOVEFILE_REPLACE_EXISTING);
}

// Records the shaders of one pipeline call and, if the driver refused it, what that pipeline needs.
static void AuditPipeline(const char* api, const PipeShaders& p, HRESULT hr) {
    AcquireSRWLockExclusive(&g_auditLock);
    g_pipelineCalls++;
    uint64_t flags = 0;
    uint32_t sem = 0;
    std::string stages;
    for (int st = 0; st < kStageCount; st++) {
        std::string hash;
        const AuditShader* s = AuditShaderLocked(p.s[st], st, hash);
        if (!s) continue;
        flags |= s->flags;
        sem |= s->sem;
        stages += " ";
        stages += kStageNames[st];
        stages += "=" + hash;
    }
    bool newRefusal = false;
    if (FAILED(hr)) {
        g_refusedCalls++;
        char head[96];
        snprintf(head, sizeof head, "%s -> 0x%08lx", api, (unsigned long)hr);
        std::string line = head + stages;
        if (g_refusedSeen.size() < 10000 && g_refusedSeen.insert(line).second) {   // a retried pipeline counts once
            newRefusal = true;
            for (int i = 0; i < 64; i++)
                if (flags >> i & 1) g_flagCount[i].refused++;
            for (int i = 0; i < kSemCount; i++)
                if (sem >> i & 1) g_semCount[i].refused++;
            line += " | needs:" + FeatureList(flags, sem);
            if (g_refused.size() < kMaxListed) g_refused.push_back(line);
            if (g_refusedSeen.size() <= 50) Log("audit: refused pipeline %s", line.c_str());
        }
    }
    if (newRefusal || g_pipelineCalls == 1 || g_auditShaders.size() >= g_reportedShaders + 256)
        WriteAuditReportLocked();
    ReleaseSRWLockExclusive(&g_auditLock);
}

static const char* FeatureName(D3D12_FEATURE f) {
    switch (f) {
        case D3D12_FEATURE_D3D12_OPTIONS: return "OPTIONS";
        case D3D12_FEATURE_ARCHITECTURE: return "ARCHITECTURE";
        case D3D12_FEATURE_FEATURE_LEVELS: return "FEATURE_LEVELS";
        case D3D12_FEATURE_GPU_VIRTUAL_ADDRESS_SUPPORT: return "GPU_VIRTUAL_ADDRESS_SUPPORT";
        case D3D12_FEATURE_SHADER_MODEL: return "SHADER_MODEL";
        case D3D12_FEATURE_D3D12_OPTIONS1: return "OPTIONS1";
        case D3D12_FEATURE_ROOT_SIGNATURE: return "ROOT_SIGNATURE";
        case D3D12_FEATURE_ARCHITECTURE1: return "ARCHITECTURE1";
        case D3D12_FEATURE_D3D12_OPTIONS2: return "OPTIONS2";
        case D3D12_FEATURE_SHADER_CACHE: return "SHADER_CACHE";
        case D3D12_FEATURE_D3D12_OPTIONS3: return "OPTIONS3";
        case D3D12_FEATURE_D3D12_OPTIONS4: return "OPTIONS4";
        case D3D12_FEATURE_D3D12_OPTIONS5: return "OPTIONS5";
        case D3D12_FEATURE_D3D12_OPTIONS6: return "OPTIONS6 (VRS)";
        case D3D12_FEATURE_D3D12_OPTIONS7: return "OPTIONS7 (mesh, sampler feedback)";
        case D3D12_FEATURE_D3D12_OPTIONS8: return "OPTIONS8";
        case D3D12_FEATURE_D3D12_OPTIONS9: return "OPTIONS9";
        default: return nullptr;
    }
}

static void AuditQuery(D3D12_FEATURE f, UINT size, const std::string& in, HRESULT hr, const std::string& out) {
    char head[96];
    const char* name = FeatureName(f);
    if (name) snprintf(head, sizeof head, "%s size=%u", name, size);
    else snprintf(head, sizeof head, "feature %d size=%u", (int)f, size);
    AcquireSRWLockExclusive(&g_auditLock);
    if (g_queries.size() < kMaxListed && g_querySeen.insert(std::to_string((int)f) + ":" + in).second) {
        char res[32];
        snprintf(res, sizeof res, " -> 0x%08lx", (unsigned long)hr);
        g_queries.push_back(head + std::string(" in=") + in + res + " out=" + out);
    }
    ReleaseSRWLockExclusive(&g_auditLock);
}

// Asks the device what it supports, to mark which shader feature flags this GPU lacks.
static void AuditQueryCaps(ID3D12Device* dev) {
    t_internal = true;
    auto q = [&](D3D12_FEATURE f, void* d, UINT n) { return SUCCEEDED(dev->CheckFeatureSupport(f, d, n)); };
    D3D12_FEATURE_DATA_D3D12_OPTIONS o0 = {};
    D3D12_FEATURE_DATA_D3D12_OPTIONS1 o1 = {};
    D3D12_FEATURE_DATA_D3D12_OPTIONS3 o3 = {};
    D3D12_FEATURE_DATA_D3D12_OPTIONS4 o4 = {};
    D3D12_FEATURE_DATA_D3D12_OPTIONS5 o5 = {};
    D3D12_FEATURE_DATA_D3D12_OPTIONS6 o6 = {};
    D3D12_FEATURE_DATA_D3D12_OPTIONS7 o7 = {};
    D3D12_FEATURE_DATA_D3D12_OPTIONS9 o9 = {};
    bool h0 = q(D3D12_FEATURE_D3D12_OPTIONS, &o0, sizeof o0), h1 = q(D3D12_FEATURE_D3D12_OPTIONS1, &o1, sizeof o1),
         h3 = q(D3D12_FEATURE_D3D12_OPTIONS3, &o3, sizeof o3), h4 = q(D3D12_FEATURE_D3D12_OPTIONS4, &o4, sizeof o4),
         h5 = q(D3D12_FEATURE_D3D12_OPTIONS5, &o5, sizeof o5), h6 = q(D3D12_FEATURE_D3D12_OPTIONS6, &o6, sizeof o6),
         h7 = q(D3D12_FEATURE_D3D12_OPTIONS7, &o7, sizeof o7), h9 = q(D3D12_FEATURE_D3D12_OPTIONS9, &o9, sizeof o9);
    int sm = 0;   // highest shader model the runtime and driver accept, e.g. 0x66
    for (int v = 0x69; v >= 0x60 && !sm; v--) {
        D3D12_FEATURE_DATA_SHADER_MODEL d = {(D3D_SHADER_MODEL)v};
        if (q(D3D12_FEATURE_SHADER_MODEL, &d, sizeof d)) sm = d.HighestShaderModel;
    }
    t_internal = false;

    std::fill(std::begin(g_capSupported), std::end(g_capSupported), -1);
    auto set = [](int bit, bool have, bool v) { g_capSupported[bit] = have ? (v ? 1 : 0) : -1; };
    for (int bit : {1, 2, 6, 7}) set(bit, true, true);   // part of feature level 11_0+
    set(0, h0, o0.DoublePrecisionFloatShaderOps);
    set(3, h0, o0.ResourceBindingTier >= D3D12_RESOURCE_BINDING_TIER_2);
    set(4, h0, o0.MinPrecisionSupport != D3D12_SHADER_MIN_PRECISION_SUPPORT_NONE);
    set(5, h0, o0.DoublePrecisionFloatShaderOps);
    set(8, h0, o0.TiledResourcesTier >= D3D12_TILED_RESOURCES_TIER_2);
    set(9, h0, o0.PSSpecifiedStencilRefSupported);
    set(10, h0, o0.ConservativeRasterizationTier >= D3D12_CONSERVATIVE_RASTERIZATION_TIER_3);
    set(11, h0, o0.TypedUAVLoadAdditionalFormats);
    set(12, h0, o0.ROVsSupported);
    set(13, h0, o0.VPAndRTArrayIndexFromAnyShaderFeedingRasterizerSupportedWithoutGSEmulation);
    set(14, h1, o1.WaveOps);
    set(15, h1, o1.Int64ShaderOps);
    set(16, h3, o3.ViewInstancingTier != D3D12_VIEW_INSTANCING_TIER_NOT_SUPPORTED);
    set(17, h3, o3.BarycentricsSupported);
    set(18, h4, o4.Native16BitShaderOpsSupported);
    set(19, h6, o6.VariableShadingRateTier >= D3D12_VARIABLE_SHADING_RATE_TIER_2);
    set(20, h5, o5.RaytracingTier >= D3D12_RAYTRACING_TIER_1_1);
    set(21, h7, o7.SamplerFeedbackTier != D3D12_SAMPLER_FEEDBACK_TIER_NOT_SUPPORTED);
    set(22, h9, o9.AtomicInt64OnTypedResourceSupported);
    set(23, h9, o9.AtomicInt64OnGroupSharedSupported);
    set(24, h9, o9.DerivativesInMeshAndAmplificationShadersSupported);
    set(25, h0 && sm, sm >= 0x66 && o0.ResourceBindingTier >= D3D12_RESOURCE_BINDING_TIER_3);
    set(26, h0 && sm, sm >= 0x66 && o0.ResourceBindingTier >= D3D12_RESOURCE_BINDING_TIER_3);
    set(27, h9, o9.WaveMMATier != D3D12_WAVE_MMA_TIER_NOT_SUPPORTED);

    char line[400];
    snprintf(line, sizeof line,
             "shader model %d.%d, resource binding tier %d, conservative raster tier %d, VRS tier %d, "
             "mesh shader tier %d, sampler feedback tier %d, raytracing tier %d, barycentrics %d, native 16-bit %d, "
             "wave ops %d (lanes %u-%u), int64 atomics typed/groupshared %d/%d",
             sm >> 4, sm & 15, (int)o0.ResourceBindingTier, (int)o0.ConservativeRasterizationTier,
             (int)o6.VariableShadingRateTier, (int)o7.MeshShaderTier, (int)o7.SamplerFeedbackTier,
             (int)o5.RaytracingTier, (int)o3.BarycentricsSupported, (int)o4.Native16BitShaderOpsSupported,
             (int)o1.WaveOps, o1.WaveLaneCountMin, o1.WaveLaneCountMax, (int)o9.AtomicInt64OnTypedResourceSupported,
             (int)o9.AtomicInt64OnGroupSharedSupported);
    AcquireSRWLockExclusive(&g_auditLock);
    g_capsLine = line;
    ReleaseSRWLockExclusive(&g_auditLock);
    Log("audit caps: %s", line);
}

// ---------------------------------------------------------------------------------------------
// Pipeline state stream (CreatePipelineState / LoadPipeline) handling
// ---------------------------------------------------------------------------------------------
struct RtFormatArray { DXGI_FORMAT f[8]; UINT n; };
// Local copy of D3D12_PIPELINE_STATE_STREAM_DESC (same layout) so we don't depend on the SDK version.
struct PsoStreamDesc { SIZE_T SizeInBytes; void* pPipelineStateSubobjectStream; };
static inline size_t AlignUp(size_t v, size_t a) { return (v + a - 1) & ~(a - 1); }

// Stage of a shader subobject type (VS PS DS HS GS CS AS MS), or -1.
static int StageOfSubobject(uint32_t type) {
    switch (type) {
        case 1: return kVS; case 2: return kPS; case 3: return kDS; case 4: return kHS;
        case 5: return kGS; case 6: return kCS; case 24: return kAS; case 25: return kMS;
        default: return -1;
    }
}

// Walks the subobject stream using the known layout of each subobject type. Returns false if it meets a type
// it does not know. Output: offsets of each shader stage's payload and of the CACHED_PSO payload (-1 if absent).
// Calls f(type, payload) for each subobject; false on a type it does not know.
template <class F>
static bool WalkStream(const uint8_t* s, size_t size, F f) {
    size_t off = 0;
    while (off + 8 <= size) {
        uint32_t type = *(const uint32_t*)(s + off);
        size_t isz = 0, ial = 0;
        switch (type) {
            case 0:  isz = sizeof(void*); ial = alignof(void*); break;                                   // ROOT_SIGNATURE
            case 1: case 2: case 3: case 4: case 5: case 6: case 24: case 25:                           // VS PS DS HS GS CS AS MS
                isz = sizeof(D3D12_SHADER_BYTECODE); ial = alignof(D3D12_SHADER_BYTECODE); break;
            case 7:  isz = sizeof(D3D12_STREAM_OUTPUT_DESC); ial = alignof(D3D12_STREAM_OUTPUT_DESC); break;
            case 8:  isz = sizeof(D3D12_BLEND_DESC); ial = alignof(D3D12_BLEND_DESC); break;
            case 9:  isz = 4; ial = 4; break;                                                            // SAMPLE_MASK
            case 10: isz = sizeof(D3D12_RASTERIZER_DESC); ial = alignof(D3D12_RASTERIZER_DESC); break;
            case 11: isz = sizeof(D3D12_DEPTH_STENCIL_DESC); ial = alignof(D3D12_DEPTH_STENCIL_DESC); break;
            case 12: isz = sizeof(D3D12_INPUT_LAYOUT_DESC); ial = alignof(D3D12_INPUT_LAYOUT_DESC); break;
            case 13: case 14: isz = 4; ial = 4; break;                                                   // IB_STRIP_CUT, PRIM_TOPOLOGY
            case 15: isz = sizeof(RtFormatArray); ial = alignof(RtFormatArray); break;                   // RENDER_TARGET_FORMATS
            case 16: isz = 4; ial = 4; break;                                                            // DEPTH_STENCIL_FORMAT
            case 17: isz = sizeof(DXGI_SAMPLE_DESC); ial = alignof(DXGI_SAMPLE_DESC); break;
            case 18: isz = 4; ial = 4; break;                                                            // NODE_MASK
            case 19: isz = sizeof(D3D12_CACHED_PIPELINE_STATE); ial = alignof(D3D12_CACHED_PIPELINE_STATE); break;
            case 20: isz = 4; ial = 4; break;                                                            // FLAGS
            case 21: isz = 56; ial = 4; break;                                                           // DEPTH_STENCIL1 (sizeof D3D12_DEPTH_STENCIL_DESC1)
            case 22: isz = 24; ial = 8; break;                                                           // VIEW_INSTANCING (sizeof D3D12_VIEW_INSTANCING_DESC)
            default: return false;   // newer subobject types: not handled
        }
        size_t inner = AlignUp(off + 4, ial);
        if (inner + isz > size) return false;
        f(type, inner);
        off = AlignUp(inner + isz, 8);
    }
    return true;
}

static bool ParseStream(const uint8_t* s, size_t size, size_t shaderInner[kStageCount], size_t* cachedInner) {
    std::fill(shaderInner, shaderInner + kStageCount, (size_t)-1);
    *cachedInner = (size_t)-1;
    return WalkStream(s, size, [&](uint32_t type, size_t inner) {
        int stage = StageOfSubobject(type);
        if (stage >= 0) shaderInner[stage] = inner;
        if (type == 19) *cachedInner = inner;
    });
}

// Fixed-function state of a graphics pipeline, in one short line. Null pointers mean the D3D12 defaults.
struct PipeFixed {
    const D3D12_RASTERIZER_DESC* rs = nullptr;
    const D3D12_DEPTH_STENCIL_DESC* ds = nullptr;
    int depthBounds = -1;                   // DEPTH_STENCIL1 only
    const D3D12_BLEND_DESC* bl = nullptr;
    UINT sampleMask = UINT_MAX;
    const DXGI_FORMAT* rt = nullptr;
    UINT nrt = 0;
    int dsv = -1, topo = -1, cut = -1, samples = -1, quality = -1, layout = -1, views = -1, flags = -1;
};
static std::string DescribeFixed(const PipeFixed& p) {
    char b[400];
    int n = 0;
    auto add = [&](const char* fmt, auto... a) {
        if (n < (int)sizeof b) n += snprintf(b + n, sizeof b - n, fmt, a...);
    };
    if (p.rs)
        add(" rs=fill%d,cull%d,ccw%d,bias%d/%g/%g,clip%d,msaa%d,aaline%d,forced%u,cons%d", (int)p.rs->FillMode,
            (int)p.rs->CullMode, (int)p.rs->FrontCounterClockwise, p.rs->DepthBias, p.rs->DepthBiasClamp,
            p.rs->SlopeScaledDepthBias, (int)p.rs->DepthClipEnable, (int)p.rs->MultisampleEnable,
            (int)p.rs->AntialiasedLineEnable, p.rs->ForcedSampleCount, (int)p.rs->ConservativeRaster);
    else
        add(" rs=default");
    if (p.ds)
        add(" ds=z%d,w%d,f%d,st%d", (int)p.ds->DepthEnable, (int)p.ds->DepthWriteMask, (int)p.ds->DepthFunc,
            (int)p.ds->StencilEnable);
    else
        add(" ds=default");
    if (p.depthBounds >= 0) add(",bounds%d", p.depthBounds);
    if (p.bl) {
        const D3D12_RENDER_TARGET_BLEND_DESC& r = p.bl->RenderTarget[0];
        add(" bl=a2c%d,ind%d,rt0:en%d,lo%d,mask%x", (int)p.bl->AlphaToCoverageEnable, (int)p.bl->IndependentBlendEnable,
            (int)r.BlendEnable, (int)r.LogicOpEnable, (unsigned)r.RenderTargetWriteMask);
    }
    if (p.sampleMask != UINT_MAX) add(" smask=%x", p.sampleMask);
    add(" rt=%u", p.nrt);
    for (UINT i = 0; i < p.nrt && i < 8; i++) add("%s%d", i ? "," : ":", p.rt ? (int)p.rt[i] : 0);
    if (p.dsv >= 0) add(" dsv=%d", p.dsv);
    if (p.samples >= 0) add(" samples=%d/%d", p.samples, p.quality);
    if (p.topo >= 0) add(" topo=%d", p.topo);
    if (p.cut > 0) add(" cut=%d", p.cut);
    if (p.layout >= 0) add(" il=%d", p.layout);
    if (p.views > 0) add(" views=%d", p.views);
    if (p.flags > 0) add(" flags=%d", p.flags);
    return std::string(b, std::min(n, (int)sizeof b - 1));
}

static std::string StreamFixed(const uint8_t* s, size_t size) {
    PipeFixed p;
    bool ok = WalkStream(s, size, [&](uint32_t type, size_t inner) {
        const uint8_t* v = s + inner;
        switch (type) {
            case 8:  p.bl = (const D3D12_BLEND_DESC*)v; break;
            case 9:  p.sampleMask = *(const UINT*)v; break;
            case 10: p.rs = (const D3D12_RASTERIZER_DESC*)v; break;
            case 11: p.ds = (const D3D12_DEPTH_STENCIL_DESC*)v; break;
            case 12: p.layout = (int)((const D3D12_INPUT_LAYOUT_DESC*)v)->NumElements; break;
            case 13: p.cut = *(const int*)v; break;
            case 14: p.topo = *(const int*)v; break;
            case 15: p.rt = ((const RtFormatArray*)v)->f; p.nrt = ((const RtFormatArray*)v)->n; break;
            case 16: p.dsv = *(const int*)v; break;
            case 17: p.samples = (int)((const DXGI_SAMPLE_DESC*)v)->Count; p.quality = (int)((const DXGI_SAMPLE_DESC*)v)->Quality; break;
            case 20: p.flags = *(const int*)v; break;
            case 21: {
                // DEPTH_STENCIL1 = DEPTH_STENCIL_DESC (52 bytes) + DepthBoundsTestEnable
                p.ds = (const D3D12_DEPTH_STENCIL_DESC*)v;
                p.depthBounds = *(const int*)(v + 52);
                break;
            }
            case 22: p.views = (int)*(const UINT*)v; break;
        }
    });
    return ok ? DescribeFixed(p) : std::string(" state=?");
}

// Fallback when ParseStream fails: for each stage, the first 8-byte aligned {type, ptr->'DXBC', size} entry.
static void FindShadersHeuristic(const uint8_t* s, size_t size, size_t shaderInner[kStageCount]) {
    std::fill(shaderInner, shaderInner + kStageCount, (size_t)-1);
    for (size_t off = 0; off + 24 <= size; off += 8) {
        int stage = StageOfSubobject(*(const uint32_t*)(s + off));
        if (stage < 0 || shaderInner[stage] != (size_t)-1) continue;
        const uint8_t* p = *(const uint8_t* const*)(s + off + 8);
        size_t len = *(const size_t*)(s + off + 16);
        if (len >= 36 && len < (64u << 20) && IsReadable(p, 4) && !memcmp(p, "DXBC", 4)) shaderInner[stage] = off + 8;
    }
}

// Offsets of every shader stage in the stream, by parsing or, failing that, by heuristic.
static void LocateStreamShaders(const uint8_t* s, size_t n, size_t shaderInner[kStageCount], size_t* cOff) {
    if (ParseStream(s, n, shaderInner, cOff)) return;
    static std::atomic<bool> warned{false};
    if (!warned.exchange(true)) Log("pipeline stream contains a subobject type I don't know; using heuristic shader search");
    FindShadersHeuristic(s, n, shaderInner);
    *cOff = (size_t)-1;
}

static PipeShaders StreamShaders(const PsoStreamDesc* d) {
    PipeShaders p;
    if (!d || !d->pPipelineStateSubobjectStream || d->SizeInBytes < 24) return p;
    const uint8_t* s = (const uint8_t*)d->pPipelineStateSubobjectStream;
    size_t off[kStageCount], cOff;
    LocateStreamShaders(s, d->SizeInBytes, off, &cOff);
    for (int st = 0; st < kStageCount; st++)
        if (off[st] != (size_t)-1) memcpy(&p.s[st], s + off[st], sizeof(D3D12_SHADER_BYTECODE));
    if (g_cfg.dred && off[kCS] == (size_t)-1) p.state = StreamFixed(s, d->SizeInBytes);
    return p;
}

static PipeShaders GraphicsShaders(const D3D12_GRAPHICS_PIPELINE_STATE_DESC& d) {
    PipeShaders p;
    p.s[kVS] = d.VS; p.s[kPS] = d.PS; p.s[kDS] = d.DS; p.s[kHS] = d.HS; p.s[kGS] = d.GS;
    if (g_cfg.dred) {
        PipeFixed f;
        f.rs = &d.RasterizerState;
        f.ds = &d.DepthStencilState;
        f.bl = &d.BlendState;
        f.sampleMask = d.SampleMask;
        f.rt = d.RTVFormats;
        f.nrt = d.NumRenderTargets;
        f.dsv = (int)d.DSVFormat;
        f.samples = (int)d.SampleDesc.Count;
        f.quality = (int)d.SampleDesc.Quality;
        f.topo = (int)d.PrimitiveTopologyType;
        f.cut = (int)d.IBStripCutValue;
        f.layout = (int)d.InputLayout.NumElements;
        f.flags = (int)d.Flags;
        p.state = DescribeFixed(f);
    }
    return p;
}

// Builds a patched copy of the stream. Returns false if this PSO needs no change.
static bool MakePatchedStream(const PsoStreamDesc* d, std::vector<uint8_t>& buf,
                              PsoStreamDesc& nd, const std::vector<uint8_t>** replOut) {
    if (!d || !d->pPipelineStateSubobjectStream || d->SizeInBytes < 24) return false;
    const uint8_t* s = (const uint8_t*)d->pPipelineStateSubobjectStream;
    size_t n = d->SizeInBytes, off[kStageCount], cOff = (size_t)-1;
    LocateStreamShaders(s, n, off, &cOff);
    size_t psOff = off[kPS];
    if (psOff == (size_t)-1) return false;
    D3D12_SHADER_BYTECODE ps;
    memcpy(&ps, s + psOff, sizeof ps);
    const std::vector<uint8_t>* r = LookupReplacement(ps);
    if (!r) return false;
    buf.assign(s, s + n);
    D3D12_SHADER_BYTECODE nps = {r->data(), r->size()};
    memcpy(buf.data() + psOff, &nps, sizeof nps);
    if (cOff != (size_t)-1) memset(buf.data() + cOff, 0, sizeof(D3D12_CACHED_PIPELINE_STATE));
    nd.SizeInBytes = n;
    nd.pPipelineStateSubobjectStream = buf.data();
    *replOut = r;
    return true;
}

// ---------------------------------------------------------------------------------------------
// Pipeline markers (Dred=1): each pipeline the game creates is remembered with its shader hashes,
// and every SetPipelineState (or Reset with an initial pipeline) writes them as a marker into the
// command list, as an empty event (BeginEvent then EndEvent). DRED keeps event names with the
// breadcrumbs, so after a GPU hang the log names the shaders of the pipeline bound at the
// operation that never finished. In the first crash logs the only names DRED kept were the
// game's BeginEvent ones, and a UTF-16 SetMarker of ours kept none.
// ---------------------------------------------------------------------------------------------
static SRWLOCK g_psoLock = SRWLOCK_INIT;
static std::unordered_map<const void*, std::vector<uint64_t>> g_psoMarks;   // key: the ID3D12PipelineState*
static std::unordered_map<const void*, std::string> g_psoNames;            // the same names, for the draw records
static std::atomic<long long> g_psoMarkers{0};
static const wchar_t kPsoPrefix[] = L"PSO ";
static thread_local bool t_ownEvent = false;   // our own BeginEvent: not one of the game's

// The PIX format of WinPixEventRuntime (metadata 2): an event header, a color, then the string
// in UTF-16 packed 4 characters per 64-bit word, ending with the word that holds its terminating
// zero. The game's own events use UTF-16 (string info 0x0400000000000000), and only those names
// survived in the DRED breadcrumbs, so ours copy that encoding. Our strings are ASCII.
static const UINT kPixMetadata = 2;   // WINPIX_EVENT_PIX3BLOB_VERSION
static std::vector<uint64_t> PixMarker(const std::string& s) {
    std::vector<uint64_t> b;
    b.push_back(0x002ull << 10);                                  // PIXEvent_BeginEvent_NoArgs, timestamp 0
    b.push_back(0xFFFF8000ull);                                   // color (ARGB)
    b.push_back(8ull << 55);                                      // string info: chunks of 8 bytes, UTF-16
    for (size_t i = 0;; i += 4) {
        uint64_t w = 0;
        bool end = false;
        for (size_t k = 0; k < 4; k++) {
            unsigned char c = i + k < s.size() ? (unsigned char)s[i + k] : 0;
            if (!c) { end = true; break; }
            w |= (uint64_t)c << (16 * k);
        }
        b.push_back(w);
        if (end) break;
    }
    return b;
}

static bool HasReplacement(const D3D12_SHADER_BYTECODE& b) {
    if (!b.pShaderBytecode || b.BytecodeLength < 36 || !IsReadable(b.pShaderBytecode, 36)) return false;
    char hex[33];
    HashHex((const uint8_t*)b.pShaderBytecode, hex);
    AcquireSRWLockShared(&g_shLock);
    auto it = g_shaders.find(std::string(hex, 32));
    bool r = it != g_shaders.end() && !it->second.repl.empty();
    ReleaseSRWLockShared(&g_shLock);
    return r;
}

// DumpShaders=<hash>,<hash>: saves the game's shaders with these hashes, whatever their stage, to
// d3d12_proxy_dump\<hash>.dxil, for example those of the pipeline a DRED report names.
static std::unordered_set<std::string> g_dumpHashes;   // filled at init, read-only afterwards
static std::unordered_set<std::string> g_dumpedHashes;
static SRWLOCK g_dumpLock = SRWLOCK_INIT;

static void ParseDumpHashes(const wchar_t* s) {
    std::string cur;
    for (const wchar_t* c = s;; c++) {
        if (iswxdigit(*c)) { cur += (char)towlower(*c); continue; }
        if (cur.size() == 32) g_dumpHashes.insert(cur);
        else if (!cur.empty()) Log("DumpShaders: ignored '%s' (a hash is 32 hex characters)", cur.c_str());
        cur.clear();
        if (!*c) break;
    }
}

static void DumpRequested(const PipeShaders& p) {
    if (g_dumpHashes.empty()) return;
    for (int st = 0; st < kStageCount; st++) {
        const D3D12_SHADER_BYTECODE& b = p.s[st];
        if (!b.pShaderBytecode || b.BytecodeLength < 36 || !IsReadable(b.pShaderBytecode, 36) ||
            memcmp(b.pShaderBytecode, "DXBC", 4) != 0)
            continue;
        char hex[33];
        HashHex((const uint8_t*)b.pShaderBytecode, hex);
        std::string key(hex, 32);
        if (!g_dumpHashes.count(key)) continue;
        AcquireSRWLockExclusive(&g_dumpLock);
        bool first = g_dumpedHashes.insert(key).second;
        ReleaseSRWLockExclusive(&g_dumpLock);
        if (!first || !IsReadable(b.pShaderBytecode, b.BytecodeLength)) continue;
        wchar_t path[MAX_PATH];
        swprintf(path, MAX_PATH, L"%ls%hs.dxil", g_dumpDir, hex);
        WriteNewFile(path, b.pShaderBytecode, b.BytecodeLength);
        Log("DumpShaders: saved %s %s (%zu bytes)", kStageNames[st], hex, (size_t)b.BytecodeLength);
    }
}

// Whether pipeline creation must look at the shaders: for DRED names or DumpShaders.
static bool WantPipelineShaders() { return g_cfg.dred || !g_dumpHashes.empty(); }

// Hashes are those of the game's original shaders, as named in d3d12_proxy_replace and the audit.
static void NotePipeline(void** pp, HRESULT hr, const PipeShaders& p) {
    DumpRequested(p);
    if (!g_cfg.dred || FAILED(hr) || !pp || !*pp) return;
    std::string s = "PSO";
    for (int st = 0; st < kStageCount; st++) {
        const D3D12_SHADER_BYTECODE& b = p.s[st];
        if (!b.pShaderBytecode || b.BytecodeLength < 36 || !IsReadable(b.pShaderBytecode, 36) ||
            memcmp(b.pShaderBytecode, "DXBC", 4) != 0)
            continue;
        char hex[33], part[48];
        HashHex((const uint8_t*)b.pShaderBytecode, hex);
        snprintf(part, sizeof part, " %s=%s", kStageNames[st], hex);
        s += part;
    }
    if (HasReplacement(p.s[kPS])) s += " patched";
    std::vector<uint64_t> mark = PixMarker(s);
    AcquireSRWLockExclusive(&g_psoLock);
    g_psoMarks[*pp] = std::move(mark);   // an address reused by a new pipeline takes the new name
    g_psoNames[*pp] = s + p.state;       // the draw records also get the fixed-function state
    ReleaseSRWLockExclusive(&g_psoLock);
}

static void MarkPipeline(ID3D12GraphicsCommandList* cl, ID3D12PipelineState* pso) {
    if (!pso) return;
    // Five stages, " patched" and the header take 51 words in UTF-16.
    uint64_t buf[64];
    size_t words = 0;
    AcquireSRWLockShared(&g_psoLock);
    auto it = g_psoMarks.find(pso);
    if (it != g_psoMarks.end() && it->second.size() <= 64) {
        words = it->second.size();
        memcpy(buf, it->second.data(), words * sizeof(uint64_t));
    }
    ReleaseSRWLockShared(&g_psoLock);
    if (!words) {
        char s[64];
        snprintf(s, sizeof s, "PSO %p (not created through the proxy)", (void*)pso);
        std::vector<uint64_t> m = PixMarker(s);
        words = m.size();
        memcpy(buf, m.data(), words * sizeof(uint64_t));
    }
    t_ownEvent = true;
    cl->BeginEvent(kPixMetadata, buf, (UINT)(words * sizeof(uint64_t)));
    cl->EndEvent();
    t_ownEvent = false;
    g_psoMarkers.fetch_add(1, std::memory_order_relaxed);
}

static const int kCl_Reset = 10;              // ID3D12GraphicsCommandList
static const int kCl_SetPipelineState = 25;   // ID3D12GraphicsCommandList
static const int kCl_SetMarker = 56;          // ID3D12GraphicsCommandList
static const int kCl_BeginEvent = 57;         // ID3D12GraphicsCommandList
static OrigMap g_mClReset, g_mClSetPSO, g_mClSetMarker, g_mClBeginEvent;

// Logs the encoding of the game's first few events and markers, to check ours against it.
static void NoteGameEvent(const char* what, UINT metadata, const void* data, UINT size, std::atomic<int>& seen) {
    if (t_ownEvent || seen.fetch_add(1) >= 3) return;
    size_t n = std::min<size_t>(size, 48);
    Log("DRED: game %s metadata=%u size=%u data=%s", what, metadata, size,
        data && n && IsReadable(data, n) ? Hex(data, n).c_str() : "-");
}

// Barrier injection, in the [Flight] section with the names of Juranec's crash-fix-test branch,
// against the GPU hangs (DXGI_ERROR_DEVICE_HUNG) seen on Pascal. A barrier on no resource makes the
// driver finish the shader work in flight and flush the GPU caches.
// InjectBarriers (bitmask, 0 = off): 1 after Dispatch, 2 after ExecuteIndirect, 4 after draws,
//   8 at scope boundaries (before the game's BeginEvent, after its EndEvent), 16 before Close.
//   Unlike that branch, 1, 2 and 4 put the barrier after the operation, as tested against the hang.
// InjectScopes=<name>,<name>:<n>: only while one of the list's open events (PIX scopes) contains
//   one of these names; empty = everywhere. An optional :<n> puts a barrier after every n-th
//   operation of that scope instead of each one; the count goes on from one recording of a list to
//   the next, so lists shorter than n still get barriers.
// InjectMode: 1 legacy UAV barrier, 2 enhanced global barrier (sync all, UAV access), 3 both. Without
//   enhanced barrier support, mode 2 falls back to 1.
// No barrier inside a render pass (D3D12 forbids it), on bundles or on copy lists.
static const int kInjDispatch = 1, kInjIndirect = 2, kInjDraw = 4, kInjScopes = 8, kInjClose = 16;
static struct InjCfg { int mask; int mode; } g_inj;   // read at init
static bool g_enhOk = false;                          // the device supports enhanced barriers
static const int kMaxScopes = 16;
static const int kAnyScope = -2;                      // ScopeIn: no InjectScopes, so everywhere
static std::vector<std::wstring> g_scopes;            // filled at init, read-only afterwards
static int g_scopeEvery[kMaxScopes];                  // per scope: a barrier every n operations (1 = each)
static std::atomic<long long> g_scopeBarriers[kMaxScopes];
static std::atomic<long long> g_barriersAdded{0}, g_skipRp{0};
static std::atomic<long long> g_eiSeen{0}, g_eiInScope{0}, g_rpSeen{0}, g_rpInScope{0};
static void ParseScopes(const wchar_t* s) {
    std::wstring cur;
    for (const wchar_t* c = s;; c++) {
        if (*c && *c != L',') { cur += *c; continue; }
        int every = 1;
        size_t colon = cur.rfind(L':');
        if (colon != std::wstring::npos) {
            every = std::max(1, _wtoi(cur.c_str() + colon + 1));
            cur.resize(colon);
        }
        size_t a = cur.find_first_not_of(L' '), b = cur.find_last_not_of(L' ');
        if (a != std::wstring::npos && g_scopes.size() < kMaxScopes) {
            g_scopeEvery[g_scopes.size()] = every;
            g_scopes.push_back(cur.substr(a, b - a + 1));
        }
        cur.clear();
        if (!*c) break;
    }
}

// The name of a game event: metadata 0 is a UTF-16 string, 1 an ANSI string, 2 a PIX blob whose
// UTF-16 string starts after its header, color and string info words (see PixMarker).
static std::wstring EventName(UINT metadata, const void* data, UINT size) {
    std::wstring w;
    if (!data || !size || !IsReadable(data, size)) return w;
    const uint8_t* p = (const uint8_t*)data;
    if (metadata == 1) {
        for (UINT i = 0; i < size && p[i]; i++) w += (wchar_t)p[i];
    } else {
        UINT off = metadata == 2 ? 24 : 0;
        for (UINT i = off; i + 1 < size; i += 2) {
            wchar_t c = (wchar_t)(p[i] | (p[i + 1] << 8));
            if (!c) break;
            w += c;
        }
    }
    return w;
}

// The index of the first InjectScopes name this event name contains, or -1.
static int ScopeOf(const std::wstring& name) {
    for (size_t i = 0; i < g_scopes.size(); i++)
        if (name.find(g_scopes[i]) != std::wstring::npos) return (int)i;
    return -1;
}

static void LogInject() {
    std::string s;
    for (size_t i = 0; i < g_scopes.size(); i++) {
        char b[200];
        snprintf(b, sizeof b, "%s%ls (every %d) %lld", i ? ", " : "", g_scopes[i].c_str(), g_scopeEvery[i],
                 g_scopeBarriers[i].load());
        s += b;
    }
    if (!s.empty()) Log("InjectScopes: barriers per scope: %s", s.c_str());
    Log("Inject: ExecuteIndirect %lld (%lld in scopes), render passes %lld (%lld in scopes), barriers skipped in render passes %lld",
        g_eiSeen.load(), g_eiInScope.load(), g_rpSeen.load(), g_rpInScope.load(), g_skipRp.load());
}

static void ScopeBegin(ID3D12GraphicsCommandList* cl, int scope);   // after the draw records
static void ScopeEnd(ID3D12GraphicsCommandList* cl);
static int ScopeIn(ID3D12GraphicsCommandList* cl);
static int ClosingScope(ID3D12GraphicsCommandList* cl);
static void InjectBarrier(ID3D12GraphicsCommandList* cl, int scope);
static void HookCopiedVtable(ID3D12GraphicsCommandList* cl);
static std::atomic<long long> g_scopesMatched{0};

using PFN_ClEvent = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, UINT, const void*, UINT);
static void STDMETHODCALLTYPE Hook_ClSetMarker(ID3D12GraphicsCommandList* self, UINT m, const void* d, UINT n) {
    static std::atomic<int> seen{0};
    NoteGameEvent("SetMarker", m, d, n, seen);
    PFN_ClEvent o = (PFN_ClEvent)g_mClSetMarker.Find(self);
    if (o) o(self, m, d, n);
}
static void STDMETHODCALLTYPE Hook_ClBeginEvent(ID3D12GraphicsCommandList* self, UINT m, const void* d, UINT n) {
    static std::atomic<int> seen{0};
    NoteGameEvent("BeginEvent", m, d, n, seen);
    HookCopiedVtable(self);
    PFN_ClEvent o = (PFN_ClEvent)g_mClBeginEvent.Find(self);
    if (g_inj.mask && !t_ownEvent) {
        int scope = -1;
        if (!g_scopes.empty()) {
            scope = ScopeOf(EventName(m, d, n));
            if (scope >= 0) {
                long long k = ++g_scopesMatched;
                if (k == 1 || k % 100000 == 0) Log("InjectScopes: %lld scopes matched", k);
            }
            ScopeBegin(self, scope);
        }
        if ((g_inj.mask & kInjScopes) && (g_scopes.empty() || scope >= 0))
            InjectBarrier(self, g_scopes.empty() ? kAnyScope : scope);
    }
    if (o) o(self, m, d, n);
}

static const int kCl_EndEvent = 58;   // ID3D12GraphicsCommandList
static OrigMap g_mClEndEvent;
using PFN_ClEndEvent = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*);
static void STDMETHODCALLTYPE Hook_ClEndEvent(ID3D12GraphicsCommandList* self) {
    PFN_ClEndEvent o = (PFN_ClEndEvent)g_mClEndEvent.Find(self);
    if (o) o(self);
    if (!g_inj.mask || t_ownEvent) return;
    if (g_inj.mask & kInjScopes) {
        int scope = g_scopes.empty() ? kAnyScope : ClosingScope(self);
        if (scope != -1) InjectBarrier(self, scope);
    }
    if (!g_scopes.empty()) ScopeEnd(self);
}

// ---------------------------------------------------------------------------------------------
// Draw records (Dred=1): each command list keeps, for every draw it records, the arguments, the
// input-assembler state and the pipeline at that point. After a GPU hang the report shows the
// draws around the first unfinished operation, matched to DRED's history by their rank among the
// list's draws. A list may be reset as soon as it is submitted, while the GPU still runs it, so
// each list keeps its last closed recordings and the report uses the newest whose draw count
// matches the history.
// ---------------------------------------------------------------------------------------------
static const int kRecVBs = 2;                      // vertex buffer slots recorded
static const int kKeptRecordings = 3;              // closed recordings kept per list
static const size_t kMaxDrawsPerList = 1 << 16;
struct DrawRec {
    const void* pso;
    uint64_t ibVA, vbVA[kRecVBs];
    uint32_t count, inst, start, startInst, ibSize, vbSize[kRecVBs], vbStride[kRecVBs];
    int32_t baseVertex;
    uint16_t ibFmt, topo;
    bool indexed;
};
struct ClRec {
    const void* pso = nullptr;
    D3D12_INDEX_BUFFER_VIEW ib = {};
    D3D12_VERTEX_BUFFER_VIEW vb[kRecVBs] = {};
    uint16_t topo = 0;
    std::vector<DrawRec> draws;                    // the recording in progress
    std::vector<DrawRec> closed[kKeptRecordings];  // the last closed ones, newest first
    std::vector<int8_t> events;                    // InjectScopes: the game's open events, scope index or -1
    int inScope = 0;                               // how many of them are InjectScopes
    int sinceBarrier[kMaxScopes] = {};             // operations since the last barrier, per scope; kept across Reset
    bool inRp = false;                             // between BeginRenderPass and EndRenderPass
    bool cl7Known = false;                         // InjectMode 2: cl7 looked up
    ID3D12GraphicsCommandList7* cl7 = nullptr;     // the same object, if it has the interface (not AddRef'd)
};
static SRWLOCK g_clLock = SRWLOCK_INIT;
static std::unordered_map<const void*, ClRec*> g_clRecs;   // never freed: command lists are few and long-lived
static thread_local const void* t_lastCl = nullptr;        // a thread records many calls into one list
static thread_local ClRec* t_lastRec = nullptr;

static ClRec* RecOf(const void* cl) {
    if (cl == t_lastCl) return t_lastRec;
    AcquireSRWLockShared(&g_clLock);
    auto it = g_clRecs.find(cl);
    ClRec* r = it != g_clRecs.end() ? it->second : nullptr;
    ReleaseSRWLockShared(&g_clLock);
    if (!r) {
        AcquireSRWLockExclusive(&g_clLock);
        ClRec*& slot = g_clRecs[cl];
        if (!slot) slot = new ClRec;
        r = slot;
        ReleaseSRWLockExclusive(&g_clLock);
    }
    t_lastCl = cl;
    t_lastRec = r;
    return r;
}

static void ScopeBegin(ID3D12GraphicsCommandList* cl, int scope) {
    ClRec* r = RecOf(cl);
    r->events.push_back((int8_t)scope);
    r->inScope += scope >= 0;
}
static void ScopeEnd(ID3D12GraphicsCommandList* cl) {
    ClRec* r = RecOf(cl);
    if (r->events.empty()) return;   // an event begun in another list
    r->inScope -= r->events.back() >= 0;
    r->events.pop_back();
}
// The scope the game's EndEvent is about to close, or -1.
static int ClosingScope(ID3D12GraphicsCommandList* cl) {
    ClRec* r = RecOf(cl);
    return r->events.empty() ? -1 : r->events.back();
}
// The innermost open InjectScopes event of this list, -1 if none, kAnyScope without InjectScopes.
static int ScopeIn(ID3D12GraphicsCommandList* cl) {
    if (g_scopes.empty()) return kAnyScope;
    ClRec* r = RecOf(cl);
    if (!r->inScope) return -1;
    for (auto it = r->events.rbegin(); it != r->events.rend(); ++it)
        if (*it >= 0) return *it;
    return -1;
}

static void InjectBarrier(ID3D12GraphicsCommandList* cl, int scope) {
    D3D12_COMMAND_LIST_TYPE t = cl->GetType();
    if (t != D3D12_COMMAND_LIST_TYPE_DIRECT && t != D3D12_COMMAND_LIST_TYPE_COMPUTE) return;
    ClRec* r = RecOf(cl);
    if (r->inRp) {
        long long k = ++g_skipRp;
        if (k == 1 || k % 100000 == 0) Log("Inject: %lld barriers skipped inside render passes", k);
        return;
    }
    bool enh = (g_inj.mode & 2) && g_enhOk;
    if (enh && !r->cl7Known) {
        ID3D12GraphicsCommandList7* p = nullptr;
        if (SUCCEEDED(cl->QueryInterface(IID_PPV_ARGS(&p))) && p) {
            r->cl7 = p;
            p->Release();   // same object as cl, which the game keeps alive
        }
        r->cl7Known = true;
    }
    if ((g_inj.mode & 1) || !enh || !r->cl7) {
        D3D12_RESOURCE_BARRIER b = {};
        b.Type = D3D12_RESOURCE_BARRIER_TYPE_UAV;
        b.UAV.pResource = nullptr;
        cl->ResourceBarrier(1, &b);
    }
    if (enh && r->cl7) {
        D3D12_GLOBAL_BARRIER g = {D3D12_BARRIER_SYNC_ALL, D3D12_BARRIER_SYNC_ALL, D3D12_BARRIER_ACCESS_UNORDERED_ACCESS,
                                  D3D12_BARRIER_ACCESS_UNORDERED_ACCESS};
        D3D12_BARRIER_GROUP grp = {};
        grp.Type = D3D12_BARRIER_TYPE_GLOBAL;
        grp.NumBarriers = 1;
        grp.pGlobalBarriers = &g;
        r->cl7->Barrier(1, &grp);
    }
    if (scope >= 0) g_scopeBarriers[scope].fetch_add(1, std::memory_order_relaxed);
    long long n = ++g_barriersAdded;
    if (n == 1 || n % 1000000 == 0) {
        Log("Inject: %lld barriers added", n);
        LogInject();
    }
}

// After a dispatch, ExecuteIndirect or draw: the barrier InjectBarriers asks for, if in a scope.
static void BarrierAfter(ID3D12GraphicsCommandList* cl, int bit) {
    if (!(g_inj.mask & bit)) return;
    int scope = ScopeIn(cl);
    if (scope == -1) return;
    if (scope >= 0) {
        int& since = RecOf(cl)->sinceBarrier[scope];
        if (++since < g_scopeEvery[scope]) return;
        since = 0;
    }
    InjectBarrier(cl, scope);
}

static void AddDraw(const void* cl, bool indexed, UINT count, UINT inst, UINT start, INT base, UINT startInst) {
    ClRec* r = RecOf(cl);
    if (r->draws.size() >= kMaxDrawsPerList) return;   // the count then never matches the history
    DrawRec d = {};
    d.pso = r->pso;
    d.indexed = indexed;
    d.count = count;
    d.inst = inst;
    d.start = start;
    d.baseVertex = base;
    d.startInst = startInst;
    d.topo = r->topo;
    d.ibVA = r->ib.BufferLocation;
    d.ibSize = r->ib.SizeInBytes;
    d.ibFmt = (uint16_t)r->ib.Format;
    for (int i = 0; i < kRecVBs; i++) {
        d.vbVA[i] = r->vb[i].BufferLocation;
        d.vbSize[i] = r->vb[i].SizeInBytes;
        d.vbStride[i] = r->vb[i].StrideInBytes;
    }
    r->draws.push_back(d);
}

static const int kCl_DrawInstanced = 12;          // ID3D12GraphicsCommandList
static const int kCl_DrawIndexedInstanced = 13;
static const int kCl_IASetPrimitiveTopology = 20;
static const int kCl_IASetIndexBuffer = 43;
static const int kCl_IASetVertexBuffers = 44;
static OrigMap g_mClDraw, g_mClDrawIndexed, g_mClTopo, g_mClIB, g_mClVB;

using PFN_ClDraw = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, UINT, UINT, UINT, UINT);
static void STDMETHODCALLTYPE Hook_ClDraw(ID3D12GraphicsCommandList* self, UINT count, UINT inst, UINT start, UINT startInst) {
    PFN_ClDraw o = (PFN_ClDraw)g_mClDraw.Find(self);
    if (!o) return;
    AddDraw(self, false, count, inst, start, 0, startInst);
    o(self, count, inst, start, startInst);
    BarrierAfter(self, kInjDraw);
}

using PFN_ClDrawIndexed = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, UINT, UINT, UINT, INT, UINT);
static void STDMETHODCALLTYPE Hook_ClDrawIndexed(ID3D12GraphicsCommandList* self, UINT count, UINT inst, UINT start,
                                                 INT base, UINT startInst) {
    PFN_ClDrawIndexed o = (PFN_ClDrawIndexed)g_mClDrawIndexed.Find(self);
    if (!o) return;
    AddDraw(self, true, count, inst, start, base, startInst);
    o(self, count, inst, start, base, startInst);
    BarrierAfter(self, kInjDraw);
}

static const int kCl_Dispatch = 14;   // ID3D12GraphicsCommandList
static OrigMap g_mClDispatch;
using PFN_ClDispatch = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, UINT, UINT, UINT);
static void STDMETHODCALLTYPE Hook_ClDispatch(ID3D12GraphicsCommandList* self, UINT x, UINT y, UINT z) {
    PFN_ClDispatch o = (PFN_ClDispatch)g_mClDispatch.Find(self);
    if (!o) return;
    o(self, x, y, z);
    BarrierAfter(self, kInjDispatch);
}

static const int kCl_ExecuteIndirect = 59;   // ID3D12GraphicsCommandList
static const int kCl_BeginRenderPass = 68;   // ID3D12GraphicsCommandList4
static const int kCl_EndRenderPass = 69;
static OrigMap g_mClEI, g_mClBeginRp, g_mClEndRp;
using PFN_ClEI = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, ID3D12CommandSignature*, UINT, ID3D12Resource*,
                                          UINT64, ID3D12Resource*, UINT64);
static void STDMETHODCALLTYPE Hook_ClEI(ID3D12GraphicsCommandList* self, ID3D12CommandSignature* sig, UINT max,
                                        ID3D12Resource* args, UINT64 argOff, ID3D12Resource* count, UINT64 countOff) {
    PFN_ClEI o = (PFN_ClEI)g_mClEI.Find(self);
    if (!o) return;
    o(self, sig, max, args, argOff, count, countOff);
    ++g_eiSeen;
    if (ScopeIn(self) != -1) ++g_eiInScope;
    BarrierAfter(self, kInjIndirect);
}
using PFN_ClBeginRp = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList4*, UINT, const D3D12_RENDER_PASS_RENDER_TARGET_DESC*,
                                               const D3D12_RENDER_PASS_DEPTH_STENCIL_DESC*, D3D12_RENDER_PASS_FLAGS);
static void STDMETHODCALLTYPE Hook_ClBeginRp(ID3D12GraphicsCommandList4* self, UINT n,
                                             const D3D12_RENDER_PASS_RENDER_TARGET_DESC* rt,
                                             const D3D12_RENDER_PASS_DEPTH_STENCIL_DESC* ds, D3D12_RENDER_PASS_FLAGS f) {
    PFN_ClBeginRp o = (PFN_ClBeginRp)g_mClBeginRp.Find(self);
    if (!o) return;
    o(self, n, rt, ds, f);
    RecOf(self)->inRp = true;
    ++g_rpSeen;
    if (ScopeIn(self) != -1) ++g_rpInScope;
}
using PFN_ClEndRp = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList4*);
static void STDMETHODCALLTYPE Hook_ClEndRp(ID3D12GraphicsCommandList4* self) {
    PFN_ClEndRp o = (PFN_ClEndRp)g_mClEndRp.Find(self);
    if (!o) return;
    o(self);
    RecOf(self)->inRp = false;
}
// The render-pass slots exist only if the object is an ID3D12GraphicsCommandList4 (same pointer:
// the interfaces derive from one another, so they share one vtable).
static bool HasList4(ID3D12GraphicsCommandList* cl) {
    ID3D12GraphicsCommandList4* p = nullptr;
    if (FAILED(cl->QueryInterface(IID_PPV_ARGS(&p))) || !p) return false;
    bool same = (void*)p == (void*)cl;
    p->Release();
    return same;
}

using PFN_ClTopo = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, D3D12_PRIMITIVE_TOPOLOGY);
static void STDMETHODCALLTYPE Hook_ClTopo(ID3D12GraphicsCommandList* self, D3D12_PRIMITIVE_TOPOLOGY t) {
    PFN_ClTopo o = (PFN_ClTopo)g_mClTopo.Find(self);
    if (!o) return;
    RecOf(self)->topo = (uint16_t)t;
    o(self, t);
}

using PFN_ClIB = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, const D3D12_INDEX_BUFFER_VIEW*);
static void STDMETHODCALLTYPE Hook_ClIB(ID3D12GraphicsCommandList* self, const D3D12_INDEX_BUFFER_VIEW* v) {
    PFN_ClIB o = (PFN_ClIB)g_mClIB.Find(self);
    if (!o) return;
    RecOf(self)->ib = v ? *v : D3D12_INDEX_BUFFER_VIEW{};
    o(self, v);
}

using PFN_ClVB = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, UINT, UINT, const D3D12_VERTEX_BUFFER_VIEW*);
static void STDMETHODCALLTYPE Hook_ClVB(ID3D12GraphicsCommandList* self, UINT first, UINT n, const D3D12_VERTEX_BUFFER_VIEW* v) {
    PFN_ClVB o = (PFN_ClVB)g_mClVB.Find(self);
    if (!o) return;
    ClRec* r = RecOf(self);
    for (UINT i = 0; i < n; i++)
        if (first + i < (UINT)kRecVBs) r->vb[first + i] = v ? v[i] : D3D12_VERTEX_BUFFER_VIEW{};
    o(self, first, n, v);
}

using PFN_ClSetPSO = void(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, ID3D12PipelineState*);
static void STDMETHODCALLTYPE Hook_ClSetPSO(ID3D12GraphicsCommandList* self, ID3D12PipelineState* pso) {
    PFN_ClSetPSO o = (PFN_ClSetPSO)g_mClSetPSO.Find(self);
    if (!o) return;
    o(self, pso);
    RecOf(self)->pso = pso;
    MarkPipeline(self, pso);
}

// Close keeps the recording: the oldest kept buffer becomes the next one, its capacity reused.
static const int kCl_Close = 9;   // ID3D12GraphicsCommandList
static OrigMap g_mClClose;
using PFN_ClClose = HRESULT(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*);
static HRESULT STDMETHODCALLTYPE Hook_ClClose(ID3D12GraphicsCommandList* self) {
    PFN_ClClose o = (PFN_ClClose)g_mClClose.Find(self);
    if (!o) return E_FAIL;
    if (g_inj.mask & kInjClose) {
        int scope = ScopeIn(self);
        if (scope != -1) InjectBarrier(self, scope);
    }
    HRESULT hr = o(self);
    if (SUCCEEDED(hr)) {
        ClRec* r = RecOf(self);
        for (int i = kKeptRecordings - 1; i > 0; i--) std::swap(r->closed[i], r->closed[i - 1]);
        std::swap(r->closed[0], r->draws);
        r->draws.clear();
    }
    return hr;
}

using PFN_ClReset = HRESULT(STDMETHODCALLTYPE*)(ID3D12GraphicsCommandList*, ID3D12CommandAllocator*, ID3D12PipelineState*);
static HRESULT STDMETHODCALLTYPE Hook_ClReset(ID3D12GraphicsCommandList* self, ID3D12CommandAllocator* a,
                                              ID3D12PipelineState* pso) {
    HookCopiedVtable(self);
    PFN_ClReset o = (PFN_ClReset)g_mClReset.Find(self);
    if (!o) return E_FAIL;
    HRESULT hr = o(self, a, pso);
    if (SUCCEEDED(hr)) {
        ClRec* r = RecOf(self);
        r->draws.clear();   // keeps its capacity
        r->pso = pso;
        r->ib = {};
        for (auto& v : r->vb) v = {};
        r->topo = 0;
        r->events.clear();
        r->inScope = 0;
        r->inRp = false;
        MarkPipeline(self, pso);
    }
    return hr;
}

// The runtime's command lists share one implementation: patch the vtable of a list of our own.
// Game 6.498 records into copies of the command-list vtable (see OrigMap). When one of our hooks is
// reached through a copy, the copy gets our hooks too. The draw slot goes last: once it holds our
// hook, the copy counts as done.
static void HookCopiedVtable(ID3D12GraphicsCommandList* cl) {
    void** vt = *(void***)cl;
    if (vt[kCl_DrawInstanced] == (void*)Hook_ClDraw) return;   // the class vtable, or a copy done already
    int type = (int)cl->GetType();
    PatchCopy(vt, kCl_Reset, (void*)Hook_ClReset, g_mClReset, type);
    PatchCopy(vt, kCl_SetPipelineState, (void*)Hook_ClSetPSO, g_mClSetPSO, type);
    PatchCopy(vt, kCl_SetMarker, (void*)Hook_ClSetMarker, g_mClSetMarker, type);
    PatchCopy(vt, kCl_Close, (void*)Hook_ClClose, g_mClClose, type);
    PatchCopy(vt, kCl_DrawIndexedInstanced, (void*)Hook_ClDrawIndexed, g_mClDrawIndexed, type);
    PatchCopy(vt, kCl_IASetPrimitiveTopology, (void*)Hook_ClTopo, g_mClTopo, type);
    PatchCopy(vt, kCl_IASetIndexBuffer, (void*)Hook_ClIB, g_mClIB, type);
    PatchCopy(vt, kCl_IASetVertexBuffers, (void*)Hook_ClVB, g_mClVB, type);
    PatchCopy(vt, kCl_BeginEvent, (void*)Hook_ClBeginEvent, g_mClBeginEvent, type);
    if (g_inj.mask) {
        PatchCopy(vt, kCl_EndEvent, (void*)Hook_ClEndEvent, g_mClEndEvent, type);
        PatchCopy(vt, kCl_Dispatch, (void*)Hook_ClDispatch, g_mClDispatch, type);
        PatchCopy(vt, kCl_ExecuteIndirect, (void*)Hook_ClEI, g_mClEI, type);
        if (HasList4(cl)) {
            PatchCopy(vt, kCl_BeginRenderPass, (void*)Hook_ClBeginRp, g_mClBeginRp, type);
            PatchCopy(vt, kCl_EndRenderPass, (void*)Hook_ClEndRp, g_mClEndRp, type);
        }
    }
    PatchCopy(vt, kCl_DrawInstanced, (void*)Hook_ClDraw, g_mClDraw, type);
    static std::atomic<long long> copies{0};
    long long k = ++copies;
    if (k == 1 || k % 1000 == 0) Log("HookCopiedVtable: %lld copies hooked, %d distinct (last %p)", k, g_mClDraw.n.load() - 1, (void*)vt);
}

// Hooks the class vtable of one command-list type, from a list of our own.
static bool HookListClass(ID3D12Device* dev, D3D12_COMMAND_LIST_TYPE t) {
    ComPtr<ID3D12CommandAllocator> a;
    ComPtr<ID3D12GraphicsCommandList> cl;
    if (FAILED(dev->CreateCommandAllocator(t, IID_PPV_ARGS(&a))) ||
        FAILED(dev->CreateCommandList(0, t, a.Get(), nullptr, IID_PPV_ARGS(&cl)))) {
        Log("could not create a command list of type %d: its class is not hooked", (int)t);
        return false;
    }
    void** vt = *(void***)cl.Get();
    int type = (int)t;
    Log("command-list type %d: class vtable %p", type, (void*)vt);
    Patch(vt, kCl_Reset, (void*)Hook_ClReset, g_mClReset, type);
    Patch(vt, kCl_SetPipelineState, (void*)Hook_ClSetPSO, g_mClSetPSO, type);
    Patch(vt, kCl_SetMarker, (void*)Hook_ClSetMarker, g_mClSetMarker, type);
    Patch(vt, kCl_Close, (void*)Hook_ClClose, g_mClClose, type);
    Patch(vt, kCl_DrawInstanced, (void*)Hook_ClDraw, g_mClDraw, type);
    Patch(vt, kCl_DrawIndexedInstanced, (void*)Hook_ClDrawIndexed, g_mClDrawIndexed, type);
    Patch(vt, kCl_IASetPrimitiveTopology, (void*)Hook_ClTopo, g_mClTopo, type);
    Patch(vt, kCl_IASetIndexBuffer, (void*)Hook_ClIB, g_mClIB, type);
    Patch(vt, kCl_IASetVertexBuffers, (void*)Hook_ClVB, g_mClVB, type);
    Patch(vt, kCl_BeginEvent, (void*)Hook_ClBeginEvent, g_mClBeginEvent, type);
    if (g_inj.mask) {
        Patch(vt, kCl_EndEvent, (void*)Hook_ClEndEvent, g_mClEndEvent, type);
        Patch(vt, kCl_Dispatch, (void*)Hook_ClDispatch, g_mClDispatch, type);
        Patch(vt, kCl_ExecuteIndirect, (void*)Hook_ClEI, g_mClEI, type);
        if (HasList4(cl.Get())) {
            Patch(vt, kCl_BeginRenderPass, (void*)Hook_ClBeginRp, g_mClBeginRp, type);
            Patch(vt, kCl_EndRenderPass, (void*)Hook_ClEndRp, g_mClEndRp, type);
        } else {
            Log("Inject: command lists of type %d have no ID3D12GraphicsCommandList4: render passes not tracked", type);
        }
    }
    cl->Close();
    return true;
}

// Direct and compute lists: copy lists take no barrier and record no draw.
static void InstallCommandListHooks(ID3D12Device* dev) {
    if (!HookListClass(dev, D3D12_COMMAND_LIST_TYPE_DIRECT)) return;
    HookListClass(dev, D3D12_COMMAND_LIST_TYPE_COMPUTE);
    if (g_inj.mask) {
        D3D12_FEATURE_DATA_D3D12_OPTIONS12 o12 = {};
        g_enhOk = SUCCEEDED(dev->CheckFeatureSupport(D3D12_FEATURE_D3D12_OPTIONS12, &o12, sizeof o12)) &&
                  o12.EnhancedBarriersSupported;
        if (g_inj.mode & 2)
            Log("Inject: enhanced barriers %s", g_enhOk ? "supported" : "NOT supported: legacy UAV barriers used instead");
    }
}

// ---------------------------------------------------------------------------------------------
// Queue events (Dred=1): the last calls the game made on its command queues, with their time, so
// that a GPU hang can be set against the tile mappings (texture streaming through reserved
// resources), submissions and fence operations just before it. Entries are written into rings
// without a lock: a torn entry is possible, and harmless in a report.
// ---------------------------------------------------------------------------------------------
enum QEvKind : uint8_t { QE_Tiles, QE_CopyTiles, QE_Execute, QE_Signal, QE_Wait, QE_Kinds };
static const char* const kQEvNames[QE_Kinds] = {"UpdateTileMappings", "CopyTileMappings", "ExecuteCommandLists",
                                                "Signal", "Wait"};
struct QEvent {
    int64_t t;                 // QueryPerformanceCounter ticks
    const void* queue;
    const void* obj;           // the resource (tiles), the fence (signal, wait), the first list (execute)
    uint64_t value;            // the fence value; the list count (execute)
    UINT regions, ranges, tiles, nullTiles, skipTiles, flags;
    bool heap, countsGiven;
    uint8_t kind, qtype, dim;
    UINT16 mips;
    UINT height;
    UINT64 width;
    DXGI_FORMAT format;
};
static const int kQRing = 64;
static QEvent g_qAll[kQRing], g_qTiles[kQRing];
static std::atomic<uint64_t> g_qAllN{0}, g_qTilesN{0};
static std::atomic<long long> g_qCount[QE_Kinds];
static int64_t g_qpcFreq = 1;
struct Submission { int64_t t; const void* queue; uint8_t qtype; UINT lists; };
static SRWLOCK g_submitLock = SRWLOCK_INIT;
static std::unordered_map<const void*, Submission> g_lastSubmit;   // key: the command list

static QEvent NewQEvent(ID3D12CommandQueue* q, QEvKind k) {
    QEvent e = {};
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    e.t = c.QuadPart;
    e.queue = q;
    e.kind = k;
    e.qtype = (uint8_t)q->GetDesc().Type;
    return e;
}

static void PushQEvent(const QEvent& e) {
    g_qCount[e.kind]++;
    g_qAll[g_qAllN.fetch_add(1) % kQRing] = e;
    if (e.kind == QE_Tiles || e.kind == QE_CopyTiles) g_qTiles[g_qTilesN.fetch_add(1) % kQRing] = e;
}

static void DescribeResource(QEvent& e, ID3D12Resource* r) {
    if (!r) return;
    D3D12_RESOURCE_DESC d = r->GetDesc();
    e.dim = (uint8_t)d.Dimension;
    e.width = d.Width;
    e.height = d.Height;
    e.mips = d.MipLevels;
    e.format = d.Format;
}

static const int kQ_UpdateTileMappings = 8;   // ID3D12CommandQueue
static const int kQ_CopyTileMappings = 9;
static const int kQ_ExecuteCommandLists = 10;
static const int kQ_Signal = 14;
static const int kQ_Wait = 15;
static OrigMap g_mQUpdTiles, g_mQCopyTiles, g_mQExecute, g_mQSignal, g_mQWait;

// ---------------------------------------------------------------------------------------------
// SyncTiles=1 (experiment): no tile mapping overlaps GPU work of another queue. Before a mapping, its
// queue waits for the work already submitted to the other queues; after it, each other queue waits
// for the mapping before its next submission. Every queue signals a fence of ours after each
// submission and mapping, which marks those points.
// A wait is only added when it cannot close a cycle with the game's own waits: every game wait
// still pending on the queue waited for must be already satisfied, or satisfied by a signal already
// submitted on the waiting queue. Otherwise the wait is skipped and counted.
// ---------------------------------------------------------------------------------------------
using PFN_QFenceOp = HRESULT(STDMETHODCALLTYPE*)(ID3D12CommandQueue*, ID3D12Fence*, UINT64);
struct SyncQueue {
    ID3D12CommandQueue* q = nullptr;
    ID3D12Fence* fence = nullptr;      // ours, signaled on q
    UINT64 mark = 0;                   // last value signaled on fence
    UINT64 tileMark = 0;               // fence value right after the last tile mapping on q (0 = none)
    std::vector<std::pair<ID3D12Fence*, UINT64>> waits;          // waits on q not yet known complete (AddRef'd)
    std::unordered_map<const void*, UINT64> signaled;            // fence -> highest value signaled on q
    std::unordered_map<const SyncQueue*, UINT64> waited;         // other queue -> its fence value q waits for
};
static SRWLOCK g_syncLock = SRWLOCK_INIT;
static std::vector<SyncQueue*> g_syncQueues;
static std::atomic<long long> g_syncBefore{0}, g_syncAfter{0}, g_syncSkipped{0}, g_syncFailed{0};

static SyncQueue* SyncStateLocked(ID3D12CommandQueue* q) {
    for (SyncQueue* s : g_syncQueues) if (s->q == q) return s;
    SyncQueue* s = new SyncQueue;
    s->q = q;
    ComPtr<ID3D12Device> dev;
    if (FAILED(q->GetDevice(IID_PPV_ARGS(&dev))) || FAILED(dev->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&s->fence)))) {
        s->fence = nullptr;
        g_syncFailed++;
    }
    g_syncQueues.push_back(s);
    D3D12_COMMAND_QUEUE_DESC d = q->GetDesc();
    static const char* const kTypes[] = {"direct", "bundle", "compute", "copy"};
    Log("queue %p: %s, priority %d, flags %u (%zu queues seen)", (void*)q, d.Type <= 3 ? kTypes[d.Type] : "other",
        d.Priority, (unsigned)d.Flags, g_syncQueues.size());
    return s;
}

static void DropCompletedWaitsLocked(SyncQueue* s) {
    auto& w = s->waits;
    for (size_t i = 0; i < w.size();) {
        if (w[i].first->GetCompletedValue() >= w[i].second) {
            w[i].first->Release();
            w[i] = w.back();
            w.pop_back();
        } else {
            i++;
        }
    }
}

static void RecordWaitLocked(SyncQueue* s, ID3D12Fence* f, UINT64 v) {
    if (!f) return;
    if (s->waits.size() >= 256) DropCompletedWaitsLocked(s);
    f->AddRef();
    s->waits.push_back({f, v});
}

static bool SafeToWaitLocked(SyncQueue* waiter, SyncQueue* target) {
    DropCompletedWaitsLocked(target);
    for (auto& w : target->waits) {
        auto it = waiter->signaled.find(w.first);
        if (it == waiter->signaled.end() || it->second < w.second) return false;
    }
    return true;
}

static void SignalOursLocked(SyncQueue* s) {
    PFN_QFenceOp sig = (PFN_QFenceOp)g_mQSignal.Find(s->q);
    if (!s->fence || !sig) return;
    if (SUCCEEDED(sig(s->q, s->fence, s->mark + 1))) {
        s->mark++;
        s->signaled[s->fence] = s->mark;
    }
}

// waiter waits on target's fence up to value v, unless already done or unsafe.
static void WaitOnLocked(SyncQueue* waiter, SyncQueue* target, UINT64 v, std::atomic<long long>& counter) {
    if (!target->fence || v == 0 || waiter->waited[target] >= v || target->fence->GetCompletedValue() >= v) return;
    if (!SafeToWaitLocked(waiter, target)) {
        g_syncSkipped++;
        return;
    }
    PFN_QFenceOp wait = (PFN_QFenceOp)g_mQWait.Find(waiter->q);
    if (!wait || FAILED(wait(waiter->q, target->fence, v))) {
        g_syncFailed++;
        return;
    }
    waiter->waited[target] = v;
    RecordWaitLocked(waiter, target->fence, v);
    counter++;
}

// SyncTiles=2: the same rule enforced on the CPU, with nothing skipped. A mapping takes a lock that
// every submission also takes (shared), so no queue gets new work meanwhile; before the mapping the
// thread waits until all work already submitted to the other queues is finished, after it until the
// mapping itself is. Each wait gives up after kSerialTimeoutMs, so the game can be slowed down but
// never frozen; those give-ups are counted, and only they leave room for an overlap.
static SRWLOCK g_tileSerial = SRWLOCK_INIT;
static const DWORD kSerialTimeoutMs = 250;
static std::atomic<long long> g_serialMappings{0}, g_serialWaits{0}, g_serialTimeouts{0}, g_serialWaitUs{0}, g_serialMaxUs{0};

static void SerialWaitFence(ID3D12Fence* f, UINT64 v) {
    if (!f || v == 0 || f->GetCompletedValue() >= v) return;
    thread_local HANDLE ev = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!ev || FAILED(f->SetEventOnCompletion(v, ev))) {
        g_syncFailed++;
        return;
    }
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    DWORD r = WaitForSingleObject(ev, kSerialTimeoutMs);
    QueryPerformanceCounter(&t1);
    long long us = (t1.QuadPart - t0.QuadPart) * 1000000 / freq.QuadPart;
    g_serialWaits++;
    g_serialWaitUs += us;
    long long m = g_serialMaxUs.load();
    while (us > m && !g_serialMaxUs.compare_exchange_weak(m, us)) {}
    if (r != WAIT_OBJECT_0) g_serialTimeouts++;
}

static void SerialBeforeTiles(ID3D12CommandQueue* q) {
    AcquireSRWLockExclusive(&g_tileSerial);
    std::vector<std::pair<ID3D12Fence*, UINT64>> pending;
    AcquireSRWLockExclusive(&g_syncLock);
    SyncQueue* s = SyncStateLocked(q);
    for (SyncQueue* o : g_syncQueues)
        if (o != s && o->fence) pending.push_back({o->fence, o->mark});
    ReleaseSRWLockExclusive(&g_syncLock);
    for (auto& p : pending) SerialWaitFence(p.first, p.second);
}

static void SerialAfterTiles(ID3D12CommandQueue* q) {
    AcquireSRWLockExclusive(&g_syncLock);
    SyncQueue* s = SyncStateLocked(q);
    SignalOursLocked(s);
    ID3D12Fence* f = s->fence;
    UINT64 v = s->mark;
    ReleaseSRWLockExclusive(&g_syncLock);
    SerialWaitFence(f, v);
    ReleaseSRWLockExclusive(&g_tileSerial);
    g_serialMappings++;
}

// SerializeQueues=1 (experiment): no two queues run at the same time. Each submission or tile mapping
// takes g_tileSerial exclusively, waits on the CPU until the work already submitted to the other
// queues is finished, makes its call, then signals its queue's fence so that the next operation on
// another queue waits for it in turn. Work on one queue still runs back to back. Waits give up after
// kSerialTimeoutMs (counted), as with SyncTiles=2.
static void LogSyncTilesStats();

static void SerialBeginOp(ID3D12CommandQueue* q) {
    AcquireSRWLockExclusive(&g_tileSerial);
    std::vector<std::pair<ID3D12Fence*, UINT64>> pending;
    AcquireSRWLockExclusive(&g_syncLock);
    SyncQueue* s = SyncStateLocked(q);
    for (SyncQueue* o : g_syncQueues)
        if (o != s && o->fence) pending.push_back({o->fence, o->mark});
    ReleaseSRWLockExclusive(&g_syncLock);
    for (auto& p : pending) SerialWaitFence(p.first, p.second);
}

static void SerialEndOp(ID3D12CommandQueue* q) {
    AcquireSRWLockExclusive(&g_syncLock);
    SignalOursLocked(SyncStateLocked(q));
    ReleaseSRWLockExclusive(&g_syncLock);
    ReleaseSRWLockExclusive(&g_tileSerial);
    long long n = ++g_serialMappings;
    if (n == 1 || n % 50000 == 0) LogSyncTilesStats();
}

static void LogSyncTilesStats() {
    if (g_cfg.serializeQueues) {
        long long w = g_serialWaits.load();
        Log("SerializeQueues: %lld operations serialized, %lld CPU waits, %lld timed out (overlap possible), %lld failed, "
            "average wait %.2f ms, longest %.1f ms",
            g_serialMappings.load(), w, g_serialTimeouts.load(), g_syncFailed.load(),
            w ? g_serialWaitUs.load() / 1000.0 / w : 0.0, g_serialMaxUs.load() / 1000.0);
        return;
    }
    if (g_cfg.syncTiles == 2) {
        long long w = g_serialWaits.load();
        Log("SyncTiles=2: %lld mappings serialized, %lld CPU waits, %lld timed out (overlap possible), %lld failed, "
            "average wait %.2f ms, longest %.1f ms",
            g_serialMappings.load(), w, g_serialTimeouts.load(), g_syncFailed.load(),
            w ? g_serialWaitUs.load() / 1000.0 / w : 0.0, g_serialMaxUs.load() / 1000.0);
        return;
    }
    Log("SyncTiles: %lld waits before mappings, %lld waits after, %lld skipped (could deadlock), %lld failed",
        g_syncBefore.load(), g_syncAfter.load(), g_syncSkipped.load(), g_syncFailed.load());
}

static void SyncBeforeTiles(ID3D12CommandQueue* q) {
    AcquireSRWLockExclusive(&g_syncLock);
    SyncQueue* s = SyncStateLocked(q);
    for (SyncQueue* o : g_syncQueues)
        if (o != s) WaitOnLocked(s, o, o->mark, g_syncBefore);
    ReleaseSRWLockExclusive(&g_syncLock);
}

static void SyncAfterTiles(ID3D12CommandQueue* q) {
    AcquireSRWLockExclusive(&g_syncLock);
    SyncQueue* s = SyncStateLocked(q);
    SignalOursLocked(s);
    s->tileMark = s->mark;
    ReleaseSRWLockExclusive(&g_syncLock);
    long long n = g_qCount[QE_Tiles].load();
    if (n == 1 || n % 20000 == 0) LogSyncTilesStats();
}

static void SyncBeforeExecute(ID3D12CommandQueue* q) {
    AcquireSRWLockExclusive(&g_syncLock);
    SyncQueue* s = SyncStateLocked(q);
    for (SyncQueue* o : g_syncQueues)
        if (o != s) WaitOnLocked(s, o, o->tileMark, g_syncAfter);
    ReleaseSRWLockExclusive(&g_syncLock);
}

static void SyncAfterExecute(ID3D12CommandQueue* q) {
    AcquireSRWLockExclusive(&g_syncLock);
    SignalOursLocked(SyncStateLocked(q));
    ReleaseSRWLockExclusive(&g_syncLock);
}

static void SyncGameFenceOp(ID3D12CommandQueue* q, bool isWait, ID3D12Fence* f, UINT64 v) {
    AcquireSRWLockExclusive(&g_syncLock);
    SyncQueue* s = SyncStateLocked(q);
    if (isWait) {
        RecordWaitLocked(s, f, v);
    } else {
        UINT64& m = s->signaled[f];
        if (v > m) m = v;
    }
    ReleaseSRWLockExclusive(&g_syncLock);
}

using PFN_QUpdTiles = void(STDMETHODCALLTYPE*)(ID3D12CommandQueue*, ID3D12Resource*, UINT, const D3D12_TILED_RESOURCE_COORDINATE*,
                                               const D3D12_TILE_REGION_SIZE*, ID3D12Heap*, UINT, const D3D12_TILE_RANGE_FLAGS*,
                                               const UINT*, const UINT*, D3D12_TILE_MAPPING_FLAGS);
static void STDMETHODCALLTYPE Hook_QUpdTiles(ID3D12CommandQueue* self, ID3D12Resource* res, UINT regions,
                                             const D3D12_TILED_RESOURCE_COORDINATE* coords, const D3D12_TILE_REGION_SIZE* sizes,
                                             ID3D12Heap* heap, UINT ranges, const D3D12_TILE_RANGE_FLAGS* rangeFlags,
                                             const UINT* heapStarts, const UINT* counts, D3D12_TILE_MAPPING_FLAGS flags) {
    PFN_QUpdTiles o = (PFN_QUpdTiles)g_mQUpdTiles.Find(self);
    if (!o) return;
    QEvent e = NewQEvent(self, QE_Tiles);
    e.obj = res;
    e.regions = regions;
    e.ranges = ranges;
    e.flags = flags;
    e.heap = heap != nullptr;
    e.countsGiven = counts != nullptr;
    for (UINT i = 0; i < ranges; i++) {
        UINT n = counts ? counts[i] : 0;
        UINT f = rangeFlags ? rangeFlags[i] : 0;
        e.tiles += n;
        if (f & D3D12_TILE_RANGE_FLAG_NULL) e.nullTiles += n;
        if (f & D3D12_TILE_RANGE_FLAG_SKIP) e.skipTiles += n;
    }
    DescribeResource(e, res);
    PushQEvent(e);
    if (g_cfg.serializeQueues) {
        SerialBeginOp(self);
        o(self, res, regions, coords, sizes, heap, ranges, rangeFlags, heapStarts, counts, flags);
        SerialEndOp(self);
        return;
    }
    if (g_cfg.syncTiles == 2) {
        SerialBeforeTiles(self);
        o(self, res, regions, coords, sizes, heap, ranges, rangeFlags, heapStarts, counts, flags);
        SerialAfterTiles(self);
        return;
    }
    if (g_cfg.syncTiles) SyncBeforeTiles(self);
    o(self, res, regions, coords, sizes, heap, ranges, rangeFlags, heapStarts, counts, flags);
    if (g_cfg.syncTiles) SyncAfterTiles(self);
}

using PFN_QCopyTiles = void(STDMETHODCALLTYPE*)(ID3D12CommandQueue*, ID3D12Resource*, const D3D12_TILED_RESOURCE_COORDINATE*,
                                                ID3D12Resource*, const D3D12_TILED_RESOURCE_COORDINATE*,
                                                const D3D12_TILE_REGION_SIZE*, D3D12_TILE_MAPPING_FLAGS);
static void STDMETHODCALLTYPE Hook_QCopyTiles(ID3D12CommandQueue* self, ID3D12Resource* dst,
                                              const D3D12_TILED_RESOURCE_COORDINATE* dstStart, ID3D12Resource* src,
                                              const D3D12_TILED_RESOURCE_COORDINATE* srcStart, const D3D12_TILE_REGION_SIZE* size,
                                              D3D12_TILE_MAPPING_FLAGS flags) {
    PFN_QCopyTiles o = (PFN_QCopyTiles)g_mQCopyTiles.Find(self);
    if (!o) return;
    QEvent e = NewQEvent(self, QE_CopyTiles);
    e.obj = dst;
    e.regions = 1;
    e.tiles = size ? size->NumTiles : 0;
    e.countsGiven = size != nullptr;
    e.flags = flags;
    e.heap = true;
    DescribeResource(e, dst);
    PushQEvent(e);
    if (g_cfg.serializeQueues) {
        SerialBeginOp(self);
        o(self, dst, dstStart, src, srcStart, size, flags);
        SerialEndOp(self);
        return;
    }
    if (g_cfg.syncTiles == 2) {
        SerialBeforeTiles(self);
        o(self, dst, dstStart, src, srcStart, size, flags);
        SerialAfterTiles(self);
        return;
    }
    if (g_cfg.syncTiles) SyncBeforeTiles(self);
    o(self, dst, dstStart, src, srcStart, size, flags);
    if (g_cfg.syncTiles) SyncAfterTiles(self);
}

using PFN_QExecute = void(STDMETHODCALLTYPE*)(ID3D12CommandQueue*, UINT, ID3D12CommandList* const*);
static void STDMETHODCALLTYPE Hook_QExecute(ID3D12CommandQueue* self, UINT n, ID3D12CommandList* const* lists) {
    PFN_QExecute o = (PFN_QExecute)g_mQExecute.Find(self);
    if (!o) return;
    QEvent e = NewQEvent(self, QE_Execute);
    e.obj = n && lists ? lists[0] : nullptr;
    e.value = n;
    PushQEvent(e);
    if (lists) {
        AcquireSRWLockExclusive(&g_submitLock);
        for (UINT i = 0; i < n; i++) g_lastSubmit[lists[i]] = {e.t, self, e.qtype, n};
        ReleaseSRWLockExclusive(&g_submitLock);
    }
    if (g_cfg.serializeQueues) {
        SerialBeginOp(self);
        o(self, n, lists);
        SerialEndOp(self);
        return;
    }
    if (g_cfg.syncTiles == 2) {
        AcquireSRWLockShared(&g_tileSerial);
        o(self, n, lists);
        SyncAfterExecute(self);
        ReleaseSRWLockShared(&g_tileSerial);
        return;
    }
    if (g_cfg.syncTiles) SyncBeforeExecute(self);
    o(self, n, lists);
    if (g_cfg.syncTiles) SyncAfterExecute(self);
}

using PFN_QFence = HRESULT(STDMETHODCALLTYPE*)(ID3D12CommandQueue*, ID3D12Fence*, UINT64);
static HRESULT QFence(OrigMap& m, QEvKind k, ID3D12CommandQueue* self, ID3D12Fence* f, UINT64 v) {
    PFN_QFence o = (PFN_QFence)m.Find(self);
    if (!o) return E_FAIL;
    QEvent e = NewQEvent(self, k);
    e.obj = f;
    e.value = v;
    PushQEvent(e);
    HRESULT hr = o(self, f, v);
    if (g_cfg.syncTiles == 1 && SUCCEEDED(hr)) SyncGameFenceOp(self, k == QE_Wait, f, v);
    return hr;
}
static HRESULT STDMETHODCALLTYPE Hook_QSignal(ID3D12CommandQueue* self, ID3D12Fence* f, UINT64 v) {
    return QFence(g_mQSignal, QE_Signal, self, f, v);
}
static HRESULT STDMETHODCALLTYPE Hook_QWait(ID3D12CommandQueue* self, ID3D12Fence* f, UINT64 v) {
    return QFence(g_mQWait, QE_Wait, self, f, v);
}

// Each queue type may have its own vtable: patch those of queues of our own, one per type.
static void InstallQueueHooks(ID3D12Device* dev) {
    LARGE_INTEGER f;
    QueryPerformanceFrequency(&f);
    g_qpcFreq = f.QuadPart;
    const D3D12_COMMAND_LIST_TYPE types[] = {D3D12_COMMAND_LIST_TYPE_DIRECT, D3D12_COMMAND_LIST_TYPE_COMPUTE,
                                             D3D12_COMMAND_LIST_TYPE_COPY};
    for (D3D12_COMMAND_LIST_TYPE t : types) {
        D3D12_COMMAND_QUEUE_DESC d = {};
        d.Type = t;
        ComPtr<ID3D12CommandQueue> q;
        if (FAILED(dev->CreateCommandQueue(&d, IID_PPV_ARGS(&q)))) {
            Log("DRED: could not create a queue of type %d; its calls are not recorded", (int)t);
            continue;
        }
        void** vt = *(void***)q.Get();
        Patch(vt, kQ_UpdateTileMappings, (void*)Hook_QUpdTiles, g_mQUpdTiles);
        Patch(vt, kQ_CopyTileMappings, (void*)Hook_QCopyTiles, g_mQCopyTiles);
        Patch(vt, kQ_ExecuteCommandLists, (void*)Hook_QExecute, g_mQExecute);
        Patch(vt, kQ_Signal, (void*)Hook_QSignal, g_mQSignal);
        Patch(vt, kQ_Wait, (void*)Hook_QWait, g_mQWait);
    }
}

static const char* QueueTypeName(uint8_t t) {
    switch (t) {
        case D3D12_COMMAND_LIST_TYPE_DIRECT: return "direct";
        case D3D12_COMMAND_LIST_TYPE_COMPUTE: return "compute";
        case D3D12_COMMAND_LIST_TYPE_COPY: return "copy";
        default: return "other";
    }
}

static double MsBefore(int64_t t, int64_t now) { return (double)(now - t) * 1000.0 / (double)g_qpcFreq; }

static int64_t QpcNow() {
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return c.QuadPart;
}

// When and where the game last submitted a list DRED reports as unfinished.
static void LogSubmission(const void* cl) {
    AcquireSRWLockShared(&g_submitLock);
    auto it = g_lastSubmit.find(cl);
    bool found = it != g_lastSubmit.end();
    Submission s = found ? it->second : Submission{};
    ReleaseSRWLockShared(&g_submitLock);
    if (found)
        Log("DRED:   submitted %.1f ms before this report on queue %p (%s), with %u list(s) in that call",
            MsBefore(s.t, QpcNow()), s.queue, QueueTypeName(s.qtype), s.lists);
    else
        Log("DRED:   no recorded submission of this list (%p)", cl);
}

static void LogQEvent(const char* prefix, const QEvent& e, int64_t now) {
    double ms = MsBefore(e.t, now);
    const char* q = QueueTypeName(e.qtype);
    switch (e.kind) {
        case QE_Tiles:
        case QE_CopyTiles: {
            char tiles[48];
            if (e.countsGiven) snprintf(tiles, sizeof tiles, "%u", e.tiles);
            else snprintf(tiles, sizeof tiles, "? (no counts)");
            Log("DRED: %s -%.1f ms %s %p %s res=%p dim=%u %llux%u mips=%u fmt=%d regions=%u ranges=%u tiles=%s null=%u skip=%u "
                "heap=%s flags=%u",
                prefix, ms, q, e.queue, kQEvNames[e.kind], e.obj, e.dim, (unsigned long long)e.width, e.height, e.mips,
                (int)e.format, e.regions, e.ranges, tiles, e.nullTiles, e.skipTiles, e.heap ? "yes" : "none", e.flags);
            break;
        }
        case QE_Execute:
            Log("DRED: %s -%.1f ms %s %p ExecuteCommandLists %llu list(s), first %p", prefix, ms, q, e.queue,
                (unsigned long long)e.value, e.obj);
            break;
        default:
            Log("DRED: %s -%.1f ms %s %p %s fence %p value %llu", prefix, ms, q, e.queue, kQEvNames[e.kind], e.obj,
                (unsigned long long)e.value);
    }
}

static void LogRing(const char* prefix, const QEvent* ring, uint64_t n, int shown, int64_t now) {
    uint64_t from = n > (uint64_t)shown ? n - shown : 0;
    for (uint64_t i = from; i < n; i++) LogQEvent(prefix, ring[i % kQRing], now);
}

static const int kQTilesShown = 16;
static const int kQAllShown = 32;
static void LogQueueEvents() {
    int64_t now = QpcNow();
    Log("DRED: queue calls since launch: %lld UpdateTileMappings, %lld CopyTileMappings, %lld ExecuteCommandLists, "
        "%lld Signal, %lld Wait",
        g_qCount[QE_Tiles].load(), g_qCount[QE_CopyTiles].load(), g_qCount[QE_Execute].load(), g_qCount[QE_Signal].load(),
        g_qCount[QE_Wait].load());
    if (g_cfg.syncTiles || g_cfg.serializeQueues) LogSyncTilesStats();
    uint64_t nt = g_qTilesN.load();
    if (nt) {
        Log("DRED: last %d tile mapping calls (time before this report):", (int)std::min<uint64_t>(nt, kQTilesShown));
        LogRing("  tiles", g_qTiles, nt, kQTilesShown, now);
    }
    uint64_t na = g_qAllN.load();
    if (na) {
        Log("DRED: last %d queue calls:", (int)std::min<uint64_t>(na, kQAllShown));
        LogRing("  queue", g_qAll, na, kQAllShown, now);
    }
}

// ---------------------------------------------------------------------------------------------
// Pipeline-creation hooks
// ---------------------------------------------------------------------------------------------
using PFN_CreateGPS = HRESULT(STDMETHODCALLTYPE*)(ID3D12Device*, const D3D12_GRAPHICS_PIPELINE_STATE_DESC*, REFIID, void**);
static HRESULT CreateGPSPatched(PFN_CreateGPS o, ID3D12Device* self, const D3D12_GRAPHICS_PIPELINE_STATE_DESC* desc,
                                REFIID riid, void** pp) {
    if (desc && desc->PS.pShaderBytecode) {
        const std::vector<uint8_t>* r = LookupReplacement(desc->PS);
        if (r) {
            D3D12_GRAPHICS_PIPELINE_STATE_DESC d = *desc;
            d.PS.pShaderBytecode = r->data();
            d.PS.BytecodeLength = r->size();
            d.CachedPSO = D3D12_CACHED_PIPELINE_STATE{};
            HRESULT hr = o(self, &d, riid, pp);
            if (SUCCEEDED(hr)) { NoteReplaced("CreateGraphicsPipelineState", *r); return hr; }
            Log("patched CreateGraphicsPipelineState failed (0x%08lx); using the original shader", (unsigned long)hr);
        }
    }
    return o(self, desc, riid, pp);
}

static HRESULT STDMETHODCALLTYPE Hook_CreateGPS(ID3D12Device* self, const D3D12_GRAPHICS_PIPELINE_STATE_DESC* desc,
                                                REFIID riid, void** pp) {
    Crumb crumb("CreateGraphicsPipelineState");
    FIRST("CreateGraphicsPipelineState");
    PFN_CreateGPS o = (PFN_CreateGPS)g_mCreateGPS.Find(self);
    if (!o) { Log("CreateGraphicsPipelineState: no original for vtable %p", (void*)*(void***)self); return E_FAIL; }
    HRESULT hr = CreateGPSPatched(o, self, desc, riid, pp);
    if (g_cfg.audit && desc) AuditPipeline("CreateGraphicsPipelineState", GraphicsShaders(*desc), hr);
    if (desc) NotePipeline(pp, hr, GraphicsShaders(*desc));
    return hr;
}

using PFN_CreatePS = HRESULT(STDMETHODCALLTYPE*)(ID3D12Device*, const PsoStreamDesc*, REFIID, void**);
static HRESULT CreatePSPatched(PFN_CreatePS o, ID3D12Device* self, const PsoStreamDesc* desc, REFIID riid, void** pp) {
    std::vector<uint8_t> buf;
    PsoStreamDesc nd = {};
    const std::vector<uint8_t>* r = nullptr;
    if (MakePatchedStream(desc, buf, nd, &r)) {
        HRESULT hr = o(self, &nd, riid, pp);
        if (SUCCEEDED(hr)) { NoteReplaced("CreatePipelineState", *r); return hr; }
        Log("patched CreatePipelineState failed (0x%08lx); using the original shader", (unsigned long)hr);
    }
    return o(self, desc, riid, pp);
}

static HRESULT STDMETHODCALLTYPE Hook_CreatePS(ID3D12Device* self, const PsoStreamDesc* desc,
                                               REFIID riid, void** pp) {
    Crumb crumb("CreatePipelineState");
    FIRST("CreatePipelineState");
    PFN_CreatePS o = (PFN_CreatePS)g_mCreatePS.Find(self);
    if (!o) { Log("CreatePipelineState: no original for vtable %p", (void*)*(void***)self); return E_FAIL; }
    HRESULT hr = CreatePSPatched(o, self, desc, riid, pp);
    if (g_cfg.audit) AuditPipeline("CreatePipelineState", StreamShaders(desc), hr);
    if (WantPipelineShaders()) NotePipeline(pp, hr, StreamShaders(desc));
    return hr;
}

// Audit and pipeline markers only: compute pipelines are never patched.
using PFN_CreateCPS = HRESULT(STDMETHODCALLTYPE*)(ID3D12Device*, const D3D12_COMPUTE_PIPELINE_STATE_DESC*, REFIID, void**);
static HRESULT STDMETHODCALLTYPE Hook_CreateCPS(ID3D12Device* self, const D3D12_COMPUTE_PIPELINE_STATE_DESC* desc,
                                                REFIID riid, void** pp) {
    Crumb crumb("CreateComputePipelineState");
    FIRST("CreateComputePipelineState");
    PFN_CreateCPS o = (PFN_CreateCPS)g_mCreateCPS.Find(self);
    if (!o) { Log("CreateComputePipelineState: no original for vtable %p", (void*)*(void***)self); return E_FAIL; }
    HRESULT hr = o(self, desc, riid, pp);
    if (desc) {
        PipeShaders p;
        p.s[kCS] = desc->CS;
        if (g_cfg.audit) AuditPipeline("CreateComputePipelineState", p, hr);
        NotePipeline(pp, hr, p);
    }
    return hr;
}

// HideCaps (experiment): capabilities the driver claims on Pascal but that this generation does not have
// in hardware (Turing and later do), reported to the game as missing so that it takes its other path.
// Each name in the ini list sets one bit: HideCaps=raytracing,barriers
enum {
    kHideRaytracing = 1,   // OPTIONS5.RaytracingTier: DXR runs as driver compute shaders on Pascal
    kHideBarriers = 2,     // OPTIONS12.EnhancedBarriersSupported
    kHideCasting = 4,      // OPTIONS12.RelaxedFormatCastingSupported
    kHideTiled4 = 8,       // OPTIONS.TiledResourcesTier 4 -> 3
    kHideDepthBias = 16,   // OPTIONS16.DynamicDepthBiasSupported
};
static const struct { const wchar_t* name; int bit; } kHideNames[] = {
    {L"raytracing", kHideRaytracing}, {L"barriers", kHideBarriers}, {L"casting", kHideCasting},
    {L"tiled4", kHideTiled4}, {L"depthbias", kHideDepthBias},
};

static int ParseHideCaps(const wchar_t* list) {
    int bits = 0;
    std::wstring s(list);
    for (wchar_t& c : s) c = (wchar_t)towlower(c);
    size_t start = 0;
    while (start <= s.size()) {
        size_t end = s.find(L',', start);
        if (end == std::wstring::npos) end = s.size();
        std::wstring tok = s.substr(start, end - start);
        tok.erase(0, tok.find_first_not_of(L" \t"));
        tok.erase(tok.find_last_not_of(L" \t") + 1);
        bool known = tok.empty();
        for (auto& h : kHideNames)
            if (tok == h.name) { bits |= h.bit; known = true; }
        if (!known) Log("HideCaps: unknown name '%ls' ignored", tok.c_str());
        start = end + 1;
    }
    return bits;
}

// Clears a 4-byte field of the game's query result, logging the first change of each field.
static void HideField(void* data, UINT size, UINT off, UINT32 to, const char* what) {
    if (!data || size < off + 4) return;
    UINT32* p = (UINT32*)((uint8_t*)data + off);
    if (*p <= to) return;
    static std::mutex m;
    static std::unordered_set<std::string> logged;
    {
        std::lock_guard<std::mutex> g(m);
        if (logged.insert(what).second) Log("HideCaps: %s %u reported to the game as %u", what, *p, to);
    }
    *p = to;
}

static void ApplyHideCaps(D3D12_FEATURE f, void* data, UINT size) {
    int h = g_cfg.hideCaps;
    switch ((int)f) {
        case 0:  if (h & kHideTiled4) HideField(data, size, 12, 3, "TiledResourcesTier"); break;          // OPTIONS
        case 27: if (h & kHideRaytracing) HideField(data, size, 8, 0, "RaytracingTier"); break;          // OPTIONS5
        case 41:                                                                                         // OPTIONS12
            if (h & kHideBarriers) HideField(data, size, 4, 0, "EnhancedBarriersSupported");
            if (h & kHideCasting) HideField(data, size, 8, 0, "RelaxedFormatCastingSupported");
            break;
        case 45: if (h & kHideDepthBias) HideField(data, size, 0, 0, "DynamicDepthBiasSupported"); break; // OPTIONS16
    }
}

// What the game asks about the GPU (audit), and the capabilities hidden from it (HideCaps).
// Per-format queries are frequent and irrelevant here.
using PFN_CheckFS = HRESULT(STDMETHODCALLTYPE*)(ID3D12Device*, D3D12_FEATURE, void*, UINT);
static HRESULT STDMETHODCALLTYPE Hook_CheckFS(ID3D12Device* self, D3D12_FEATURE f, void* data, UINT size) {
    Crumb crumb("CheckFeatureSupport");
    PFN_CheckFS o = (PFN_CheckFS)g_mCheckFS.Find(self);
    if (!o) { Log("CheckFeatureSupport: no original for vtable %p", (void*)*(void***)self); return E_FAIL; }
    if (t_internal || f == D3D12_FEATURE_FORMAT_SUPPORT || f == D3D12_FEATURE_MULTISAMPLE_QUALITY_LEVELS ||
        f == D3D12_FEATURE_FORMAT_INFO)
        return o(self, f, data, size);
    size_t n = std::min<size_t>(size, 64);
    bool readable = data && n && IsReadable(data, n);
    std::string in = readable ? Hex(data, n) : "";
    HRESULT hr = o(self, f, data, size);
    if (SUCCEEDED(hr) && readable && g_cfg.hideCaps) ApplyHideCaps(f, data, size);
    if (g_cfg.audit) AuditQuery(f, size, in, hr, readable && SUCCEEDED(hr) ? Hex(data, n) : "");
    return hr;
}

// ---- pipeline libraries: a hit in the library would hand back the ORIGINAL compiled pipeline, so for shaders
// ---- we replace we build the pipeline ourselves instead.
// ID3D12DeviceChild::GetDevice is vtable slot 7 (we avoid the SDK's ID3D12PipelineLibrary type).
static HRESULT GetDeviceOf(void* obj, REFIID riid, void** out) {
    using PFN_GetDevice = HRESULT(STDMETHODCALLTYPE*)(void*, REFIID, void**);
    return ((PFN_GetDevice)(*(void***)obj)[7])(obj, riid, out);
}

using PFN_LoadGPS = HRESULT(STDMETHODCALLTYPE*)(void*, LPCWSTR, const D3D12_GRAPHICS_PIPELINE_STATE_DESC*,
                                                REFIID, void**);
static HRESULT STDMETHODCALLTYPE Hook_LoadGPS(void* self, LPCWSTR name,
                                              const D3D12_GRAPHICS_PIPELINE_STATE_DESC* desc, REFIID riid, void** pp) {
    Crumb crumb("LoadGraphicsPipeline");
    FIRST("LoadGraphicsPipeline");
    PFN_LoadGPS o = (PFN_LoadGPS)g_mLoadGPS.Find(self);
    if (!o) { Log("LoadGraphicsPipeline: no original for vtable %p", (void*)*(void***)self); return E_FAIL; }
    if (desc && desc->PS.pShaderBytecode) {
        const std::vector<uint8_t>* r = LookupReplacement(desc->PS);
        if (r) {
            ID3D12Device* dev = nullptr;
            if (SUCCEEDED(GetDeviceOf(self, __uuidof(ID3D12Device), (void**)&dev)) && dev) {
                D3D12_GRAPHICS_PIPELINE_STATE_DESC d = *desc;
                d.PS.pShaderBytecode = r->data();
                d.PS.BytecodeLength = r->size();
                d.CachedPSO = D3D12_CACHED_PIPELINE_STATE{};
                HRESULT hr = dev->CreateGraphicsPipelineState(&d, riid, pp);
                dev->Release();
                if (SUCCEEDED(hr)) {
                    NoteReplaced("LoadGraphicsPipeline", *r);
                    NotePipeline(pp, hr, GraphicsShaders(*desc));
                    return hr;
                }
                Log("patched pipeline from LoadGraphicsPipeline failed (0x%08lx); using the library's pipeline", (unsigned long)hr);
            }
        }
    }
    HRESULT hr = o(self, name, desc, riid, pp);
    // A miss (E_INVALIDARG) is normal: the game then creates the pipeline, which the audit sees there.
    if (g_cfg.audit && desc && SUCCEEDED(hr)) AuditPipeline("LoadGraphicsPipeline", GraphicsShaders(*desc), hr);
    if (desc) NotePipeline(pp, hr, GraphicsShaders(*desc));
    return hr;
}

using PFN_LoadPipeline = HRESULT(STDMETHODCALLTYPE*)(void*, LPCWSTR, const PsoStreamDesc*,
                                                     REFIID, void**);
static HRESULT STDMETHODCALLTYPE Hook_LoadPipeline(void* self, LPCWSTR name,
                                                   const PsoStreamDesc* desc, REFIID riid, void** pp) {
    Crumb crumb("LoadPipeline");
    FIRST("LoadPipeline");
    PFN_LoadPipeline o = (PFN_LoadPipeline)g_mLoadPipeline.Find(self);
    if (!o) { Log("LoadPipeline: no original for vtable %p", (void*)*(void***)self); return E_FAIL; }
    std::vector<uint8_t> buf;
    PsoStreamDesc nd = {};
    const std::vector<uint8_t>* r = nullptr;
    if (MakePatchedStream(desc, buf, nd, &r)) {
        IUnknown* dev2 = nullptr;
        if (SUCCEEDED(GetDeviceOf(self, kDeviceIIDs[1], (void**)&dev2)) && dev2) {   // kDeviceIIDs[1] = ID3D12Device2
            PFN_CreatePS create = (PFN_CreatePS)(*(void***)dev2)[kDev_CreatePipelineState];
            HRESULT hr = create((ID3D12Device*)dev2, &nd, riid, pp);
            dev2->Release();
            if (SUCCEEDED(hr)) {
                NoteReplaced("LoadPipeline", *r);
                if (WantPipelineShaders()) NotePipeline(pp, hr, StreamShaders(desc));
                return hr;
            }
            Log("patched pipeline from LoadPipeline failed (0x%08lx); using the library's pipeline", (unsigned long)hr);
        }
    }
    HRESULT hr = o(self, name, desc, riid, pp);
    if (g_cfg.audit && SUCCEEDED(hr)) AuditPipeline("LoadPipeline", StreamShaders(desc), hr);
    if (WantPipelineShaders()) NotePipeline(pp, hr, StreamShaders(desc));
    return hr;
}

static void PatchLibrary(IUnknown* lib) {
    if (!lib) return;
    IUnknown* base = nullptr;
    if (SUCCEEDED(lib->QueryInterface(kIID_PipelineLibrary, (void**)&base)) && base) {
        Patch(*(void***)base, kLib_LoadGraphicsPipeline, (void*)Hook_LoadGPS, g_mLoadGPS);
        base->Release();
    }
    IUnknown* l1 = nullptr;
    if (SUCCEEDED(lib->QueryInterface(kIID_PipelineLibrary1, (void**)&l1)) && l1) {
        void** vt = *(void***)l1;
        Patch(vt, kLib_LoadGraphicsPipeline, (void*)Hook_LoadGPS, g_mLoadGPS);
        Patch(vt, kLib_LoadPipeline, (void*)Hook_LoadPipeline, g_mLoadPipeline);
        l1->Release();
    }
}

using PFN_CreateLib = HRESULT(STDMETHODCALLTYPE*)(ID3D12Device*, const void*, SIZE_T, REFIID, void**);
static HRESULT STDMETHODCALLTYPE Hook_CreateLib(ID3D12Device* self, const void* blob, SIZE_T len, REFIID riid, void** pp) {
    Crumb crumb("CreatePipelineLibrary");
    FIRST("CreatePipelineLibrary");
    PFN_CreateLib o = (PFN_CreateLib)g_mCreateLib.Find(self);
    if (!o) { Log("CreatePipelineLibrary: no original for vtable %p", (void*)*(void***)self); return E_FAIL; }
    HRESULT hr = o(self, blob, len, riid, pp);
    if (SUCCEEDED(hr) && pp && *pp) PatchLibrary((IUnknown*)*pp);
    return hr;
}

// ---------------------------------------------------------------------------------------------
// Device hooks + exported D3D12CreateDevice
// ---------------------------------------------------------------------------------------------
// level 0 = ID3D12Device, 1 = ID3D12Device1+, 2 = ID3D12Device2+ (which slots exist in that interface's vtable)
static void PatchDeviceVtable(void** vt, int level) {
    Patch(vt, kDev_CreateGraphicsPipelineState, (void*)Hook_CreateGPS, g_mCreateGPS);
    if (g_cfg.audit || g_cfg.dred) Patch(vt, kDev_CreateComputePipelineState, (void*)Hook_CreateCPS, g_mCreateCPS);
    if (g_cfg.audit || g_cfg.hideCaps) Patch(vt, kDev_CheckFeatureSupport, (void*)Hook_CheckFS, g_mCheckFS);
    if (level >= 1 && g_cfg.hookLibraries) Patch(vt, kDev_CreatePipelineLibrary, (void*)Hook_CreateLib, g_mCreateLib);
    if (level >= 2 && g_cfg.hookStreams) Patch(vt, kDev_CreatePipelineState, (void*)Hook_CreatePS, g_mCreatePS);
}

static void InstallDeviceHooks(IUnknown* unk) {
    ID3D12Device* dev = nullptr;
    if (FAILED(unk->QueryInterface(__uuidof(ID3D12Device), (void**)&dev)) || !dev) return;
    if (g_cfg.audit) AuditQueryCaps(dev);
    PatchDeviceVtable(*(void***)dev, 0);
    // Each interface version may have its own vtable: patch the one it actually uses, with only the slots it has.
    for (size_t i = 0; i < sizeof(kDeviceIIDs) / sizeof(kDeviceIIDs[0]); i++) {
        IUnknown* p = nullptr;
        if (SUCCEEDED(unk->QueryInterface(kDeviceIIDs[i], (void**)&p)) && p) {
            PatchDeviceVtable(*(void***)p, i == 0 ? 1 : 2);
            p->Release();
        }
    }
    // The exact pointer the game receives (base slot only; its version is unknown).
    PatchDeviceVtable(*(void***)unk, 0);
    if (g_cfg.dred || g_inj.mask) InstallCommandListHooks(dev);
    if (g_cfg.dred || g_cfg.syncTiles || g_cfg.serializeQueues) InstallQueueHooks(dev);
    Log("device hooks installed (device %p)", (void*)dev);
    dev->Release();
}

static HMODULE g_realMod = nullptr;
static void ResolveFwd() {
    if (!g_realMod) {
        wchar_t sys[MAX_PATH];
        GetSystemDirectoryW(sys, MAX_PATH);
        wcscat_s(sys, L"\\d3d12.dll");
        g_realMod = LoadLibraryW(sys);
    }
    if (!g_realMod) return;
    for (size_t i = 0; i < sizeof(kFwdNames) / sizeof(kFwdNames[0]); i++)
        g_fwd[i] = (void*)GetProcAddress(g_realMod, kFwdNames[i] ? kFwdNames[i] : MAKEINTRESOURCEA(kFwdOrds[i]));
}

// ---------------------------------------------------------------------------------------------
// DRED (Dred=1): when a device is removed, log why, the GPU operations each unfinished command
// list was at, and on a page fault the faulting address with the allocations around it.
// A fence waiting for UINT64_MAX is signalled by the runtime when its device is removed.
// The output is capped so a crash adds about a hundred lines to the log, once per process.
// ---------------------------------------------------------------------------------------------
static const int kDredMaxLists = 8;     // unfinished command lists logged
static const int kDredOpsAround = 4;    // operations shown before and after the first unfinished one
static const int kDredMaxAllocs = 8;    // allocations shown per page-fault list

static const char* const kOpNames[] = {
    "SetMarker", "BeginEvent", "EndEvent", "DrawInstanced", "DrawIndexedInstanced", "ExecuteIndirect", "Dispatch",
    "CopyBufferRegion", "CopyTextureRegion", "CopyResource", "CopyTiles", "ResolveSubresource",
    "ClearRenderTargetView", "ClearUnorderedAccessView", "ClearDepthStencilView", "ResourceBarrier", "ExecuteBundle",
    "Present", "ResolveQueryData", "BeginSubmission", "EndSubmission", "DecodeFrame", "ProcessFrames",
    "AtomicCopyBufferUint", "AtomicCopyBufferUint64", "ResolveSubresourceRegion", "WriteBufferImmediate",
    "DecodeFrame1", "SetProtectedResourceSession", "DecodeFrame2", "ProcessFrames1", "BuildRaytracingAS",
    "EmitRaytracingASPostbuildInfo", "CopyRaytracingAS", "DispatchRays", "InitializeMetaCommand",
    "ExecuteMetaCommand", "EstimateMotion", "ResolveMotionVectorHeap", "SetPipelineState1",
    "InitializeExtensionCommand", "ExecuteExtensionCommand", "DispatchMesh", "EncodeFrame",
    "ResolveEncoderOutputMetadata", "Barrier", "BeginCommandList", "DispatchGraph", "SetProgram"};

static const char* OpName(D3D12_AUTO_BREADCRUMB_OP op) {
    if ((unsigned)op < sizeof(kOpNames) / sizeof(kOpNames[0])) return kOpNames[op];
    return op == D3D12_AUTO_BREADCRUMB_OP_PROCESSFRAMES2 ? "ProcessFrames2" : "?";
}

static const char* AllocTypeName(D3D12_DRED_ALLOCATION_TYPE t) {
    switch (t) {
        case D3D12_DRED_ALLOCATION_TYPE_COMMAND_QUEUE: return "CommandQueue";
        case D3D12_DRED_ALLOCATION_TYPE_COMMAND_ALLOCATOR: return "CommandAllocator";
        case D3D12_DRED_ALLOCATION_TYPE_PIPELINE_STATE: return "PipelineState";
        case D3D12_DRED_ALLOCATION_TYPE_COMMAND_LIST: return "CommandList";
        case D3D12_DRED_ALLOCATION_TYPE_FENCE: return "Fence";
        case D3D12_DRED_ALLOCATION_TYPE_DESCRIPTOR_HEAP: return "DescriptorHeap";
        case D3D12_DRED_ALLOCATION_TYPE_HEAP: return "Heap";
        case D3D12_DRED_ALLOCATION_TYPE_QUERY_HEAP: return "QueryHeap";
        case D3D12_DRED_ALLOCATION_TYPE_COMMAND_SIGNATURE: return "CommandSignature";
        case D3D12_DRED_ALLOCATION_TYPE_PIPELINE_LIBRARY: return "PipelineLibrary";
        case D3D12_DRED_ALLOCATION_TYPE_RESOURCE: return "Resource";
        case D3D12_DRED_ALLOCATION_TYPE_STATE_OBJECT: return "StateObject";
        default: return "Other";
    }
}

static const char* RemovedReasonName(HRESULT hr) {
    switch ((unsigned long)hr) {
        case 0x887A0005: return "DXGI_ERROR_DEVICE_REMOVED";
        case 0x887A0006: return "DXGI_ERROR_DEVICE_HUNG";
        case 0x887A0007: return "DXGI_ERROR_DEVICE_RESET";
        case 0x887A0020: return "DXGI_ERROR_DRIVER_INTERNAL_ERROR";
        case 0x887A0001: return "DXGI_ERROR_INVALID_CALL";
        case 0x8007000E: return "E_OUTOFMEMORY";
        case 0: return "S_OK (not removed)";
        default: return "other";
    }
}

static std::string DebugName(const char* a, const wchar_t* w) {
    char buf[96];
    if (a && *a) snprintf(buf, sizeof buf, "%s", a);
    else if (w && *w) snprintf(buf, sizeof buf, "%ls", w);
    else return "(unnamed)";
    return buf;
}

struct DredWatch {
    ID3D12Device* dev;    // identity only, never dereferenced
    ID3D12Fence* fence;
    HANDLE event;
    HANDLE wait;
};
static SRWLOCK g_dredLock = SRWLOCK_INIT;
static std::vector<DredWatch*> g_dredWatches;
static bool g_dredDumped = false;
static thread_local bool t_inDred = false;

static const int kDredDrawsAround = 2;   // recorded draws shown before and after the first unfinished one

static bool IsDrawOp(D3D12_AUTO_BREADCRUMB_OP op) {
    return op == D3D12_AUTO_BREADCRUMB_OP_DRAWINSTANCED || op == D3D12_AUTO_BREADCRUMB_OP_DRAWINDEXEDINSTANCED;
}

static void LogDraw(const DrawRec& d, size_t idx, bool current) {
    char ib[160] = "";
    if (d.indexed) {
        UINT isz = d.ibFmt == DXGI_FORMAT_R16_UINT ? 2 : d.ibFmt == DXGI_FORMAT_R32_UINT ? 4 : 0;
        uint64_t avail = isz ? d.ibSize / isz : 0;
        bool beyond = (uint64_t)d.start + d.count > avail;
        snprintf(ib, sizeof ib, " base=%d ib=0x%llx size=%u fmt=%u (%llu indices)%s", d.baseVertex,
                 (unsigned long long)d.ibVA, d.ibSize, d.ibFmt, (unsigned long long)avail,
                 !d.ibVA ? " NO INDEX BUFFER" : beyond ? " INDEX RANGE BEYOND THE BUFFER" : "");
    }
    char vb[160] = "";
    size_t o = 0;
    for (int i = 0; i < kRecVBs && o < sizeof vb; i++)
        if (d.vbVA[i])
            o += snprintf(vb + o, sizeof vb - o, " vb%d=0x%llx size=%u stride=%u", i, (unsigned long long)d.vbVA[i],
                          d.vbSize[i], d.vbStride[i]);
    std::string pso = "(none)";
    if (d.pso) {
        AcquireSRWLockShared(&g_psoLock);
        auto it = g_psoNames.find(d.pso);
        if (it != g_psoNames.end()) pso = it->second;
        else { char p[40]; snprintf(p, sizeof p, "%p (unnamed)", d.pso); pso = p; }
        ReleaseSRWLockShared(&g_psoLock);
    }
    Log("DRED:  %sdraw %zu: %s count=%u instances=%u start=%u startInstance=%u topology=%u%s%s %s", current ? ">" : " ",
        idx, d.indexed ? "indexed" : "non-indexed", d.count, d.inst, d.start, d.startInst, d.topo, ib, vb, pso.c_str());
}

// The recorded draws around the first unfinished operation of a list. The rank of that operation
// among the history's draws gives the record; the counts must agree for the match to hold.
static void LogDraws(const D3D12_AUTO_BREADCRUMB_NODE1* n, UINT done) {
    if (!n->pCommandHistory || !n->pCommandList) return;
    UINT before = 0, total = 0;
    for (UINT i = 0; i < n->BreadcrumbCount; i++)
        if (IsDrawOp(n->pCommandHistory[i])) { total++; if (i < done) before++; }
    if (!total) return;
    AcquireSRWLockShared(&g_clLock);
    auto it = g_clRecs.find(n->pCommandList);
    ClRec* r = it != g_clRecs.end() ? it->second : nullptr;
    ReleaseSRWLockShared(&g_clLock);
    if (!r) { Log("DRED:   no draw records for this list"); return; }
    bool atDraw = done < n->BreadcrumbCount && IsDrawOp(n->pCommandHistory[done]);
    // Newest closed recording first, then the one in progress (DRED may already hold it).
    const std::vector<DrawRec>* match = nullptr;
    int which = -1;
    std::string sizes;
    for (int k = 0; k <= kKeptRecordings && !match; k++) {
        const std::vector<DrawRec>& v = k < kKeptRecordings ? r->closed[k] : r->draws;
        sizes += (sizes.empty() ? "" : ", ") + std::to_string(v.size());
        if (v.size() == total) { match = &v; which = k; }
    }
    if (!match) {
        Log("DRED:   draws: %u in the history; no kept recording matches (newest first, then open: %s)", total, sizes.c_str());
        return;
    }
    Log("DRED:   draws: %u in the history, matched %s; first unfinished operation is %sdraw %u", total,
        which < kKeptRecordings ? (which == 0 ? "the last closed recording" : "an older closed recording")
                                : "the recording in progress",
        atDraw ? "" : "after ", before);
    size_t from = before > (UINT)kDredDrawsAround ? before - kDredDrawsAround : 0;
    size_t to = std::min<size_t>(match->size(), (size_t)before + kDredDrawsAround + 1);
    for (size_t i = from; i < to; i++) LogDraw((*match)[i], i, atDraw && i == before);
}

static void LogBreadcrumbs(const D3D12_AUTO_BREADCRUMB_NODE1* head) {
    int total = 0, unfinished = 0, logged = 0;
    for (const D3D12_AUTO_BREADCRUMB_NODE1* n = head; n; n = n->pNext) {
        total++;
        UINT done = n->pLastBreadcrumbValue ? *n->pLastBreadcrumbValue : 0;
        if (done >= n->BreadcrumbCount) continue;
        unfinished++;
        if (logged >= kDredMaxLists) continue;
        logged++;
        Log("DRED: list '%s' on queue '%s': %u of %u operations completed",
            DebugName(n->pCommandListDebugNameA, n->pCommandListDebugNameW).c_str(),
            DebugName(n->pCommandQueueDebugNameA, n->pCommandQueueDebugNameW).c_str(), done, n->BreadcrumbCount);
        if (n->pCommandHistory) {
            UINT from = done > (UINT)kDredOpsAround ? done - kDredOpsAround : 0;
            UINT to = std::min<UINT>(n->BreadcrumbCount, done + kDredOpsAround + 1);
            std::string ops;
            for (UINT i = from; i < to; i++) {
                ops += i == done ? " >" : " ";
                ops += OpName(n->pCommandHistory[i]);
                if (i == done) ops += "<";
            }
            Log("DRED:   ops %u-%u:%s", from, to ? to - 1 : 0, ops.c_str());
        }
        LogSubmission(n->pCommandList);
        // The nearest game marker (PIX event name) and the nearest pipeline marker of ours at or before
        // the first unfinished operation. Pipeline state does not carry over between command lists.
        const D3D12_DRED_BREADCRUMB_CONTEXT *best = nullptr, *pso = nullptr;
        const size_t prefixLen = wcslen(kPsoPrefix);
        for (UINT i = 0; i < n->BreadcrumbContextsCount; i++) {
            const D3D12_DRED_BREADCRUMB_CONTEXT& c = n->pBreadcrumbContexts[i];
            if (!c.pContextString || c.BreadcrumbIndex > done) continue;
            const D3D12_DRED_BREADCRUMB_CONTEXT*& slot = wcsncmp(c.pContextString, kPsoPrefix, prefixLen) ? best : pso;
            if (!slot || c.BreadcrumbIndex >= slot->BreadcrumbIndex) slot = &c;
        }
        auto opAt = [n](UINT i) { return n->pCommandHistory && i < n->BreadcrumbCount ? OpName(n->pCommandHistory[i]) : "?"; };
        if (best) Log("DRED:   last marker at op %u (%s): '%.160ls'", best->BreadcrumbIndex, opAt(best->BreadcrumbIndex),
                      best->pContextString);
        if (pso) Log("DRED:   pipeline set at op %u: %.300ls", pso->BreadcrumbIndex, pso->pContextString);
        else if (g_psoMarkers.load())
            Log("DRED:   no pipeline name before op %u (%u names in this list)", done, n->BreadcrumbContextsCount);
        if (done) LogDraws(n, done);
    }
    Log("DRED: %d command lists recorded, %d unfinished, %d logged; %lld pipeline markers written", total, unfinished,
        logged, g_psoMarkers.load());
}

static void LogAllocations(const char* what, const D3D12_DRED_ALLOCATION_NODE* n) {
    int count = 0;
    for (; n; n = n->pNext, count++)
        if (count < kDredMaxAllocs)
            Log("DRED:   %s %s '%s'", what, AllocTypeName(n->AllocationType), DebugName(n->ObjectNameA, n->ObjectNameW).c_str());
    if (count > kDredMaxAllocs) Log("DRED:   ... %d more %s allocations", count - kDredMaxAllocs, what);
}

static void LogVramHistory();

static void DumpDred(ID3D12Fence* fence) {
    t_inDred = true;
    AcquireSRWLockExclusive(&g_dredLock);
    if (!g_dredDumped) {
        g_dredDumped = true;
        ComPtr<ID3D12Device> dev;
        if (FAILED(fence->GetDevice(IID_PPV_ARGS(&dev))) || !dev) {
            Log("DRED: device lost, but its interface is unavailable");
        } else {
            HRESULT reason = dev->GetDeviceRemovedReason();
            Log("DRED: device %p removed, reason 0x%08lx %s", (void*)dev.Get(), (unsigned long)reason, RemovedReasonName(reason));
            ComPtr<ID3D12DeviceRemovedExtendedData1> dred;
            if (FAILED(dev.As(&dred))) {
                Log("DRED: no data (DRED was not enabled before the device was created)");
            } else {
                D3D12_DRED_AUTO_BREADCRUMBS_OUTPUT1 bc = {};
                HRESULT hr = dred->GetAutoBreadcrumbsOutput1(&bc);
                if (SUCCEEDED(hr)) LogBreadcrumbs(bc.pHeadAutoBreadcrumbNode);
                else Log("DRED: no breadcrumbs (0x%08lx)", (unsigned long)hr);
                D3D12_DRED_PAGE_FAULT_OUTPUT pf = {};
                hr = dred->GetPageFaultAllocationOutput(&pf);
                if (SUCCEEDED(hr) && pf.PageFaultVA) {
                    Log("DRED: page fault at GPU address 0x%016llx", (unsigned long long)pf.PageFaultVA);
                    LogAllocations("existing", pf.pHeadExistingAllocationNode);
                    LogAllocations("recently freed", pf.pHeadRecentFreedAllocationNode);
                } else {
                    Log("DRED: no page fault reported");
                }
            }
            LogQueueEvents();
            LogVramHistory();
        }
    }
    ReleaseSRWLockExclusive(&g_dredLock);
    t_inDred = false;
}

static void CALLBACK OnDeviceRemoved(PVOID ctx, BOOLEAN) { DumpDred(((DredWatch*)ctx)->fence); }

// ---------------------------------------------------------------------------------------------
// Video memory (Dred=1): every kVramPeriodMs a thread reads the game's video memory usage and the
// budget Windows gives it (IDXGIAdapter3::QueryVideoMemoryInfo), for dedicated (local) and shared
// (non-local) memory. The last minute is kept for the crash report, with session peaks and the time
// spent over budget; a summary also goes to the log every 2 minutes.
// ---------------------------------------------------------------------------------------------
struct VramSample { int64_t t; UINT64 localUse, localBudget, sharedUse, sharedBudget; };
static const DWORD kVramPeriodMs = 250;
static const int kVramKept = 240;   // one minute
static SRWLOCK g_vramLock = SRWLOCK_INIT;
static VramSample g_vram[kVramKept];
static long long g_vramN = 0;
static UINT64 g_vramPeakLocal = 0, g_vramPeakShared = 0, g_vramMinBudget = UINT64_MAX;
static double g_vramPeakRatio = 0, g_vramOverMs = 0;
static long long g_vramOverEpisodes = 0;
static std::atomic<bool> g_vramStarted{false};

static double Mb(UINT64 b) { return b / (1024.0 * 1024.0); }

static void LogVramSummary(const char* prefix) {
    AcquireSRWLockShared(&g_vramLock);
    long long n = g_vramN;
    VramSample last = n ? g_vram[(n - 1) % kVramKept] : VramSample{};
    Log("%sVRAM: %lld samples; now local %.0f / %.0f MB budget, shared %.0f / %.0f MB; session peak local %.0f MB "
        "(%.0f%% of budget), shared %.0f MB, lowest budget %.0f MB; over budget %lld times, %.1f s in all",
        prefix, n, Mb(last.localUse), Mb(last.localBudget), Mb(last.sharedUse), Mb(last.sharedBudget), Mb(g_vramPeakLocal),
        g_vramPeakRatio * 100, Mb(g_vramPeakShared), g_vramMinBudget == UINT64_MAX ? 0.0 : Mb(g_vramMinBudget),
        g_vramOverEpisodes, g_vramOverMs / 1000.0);
    ReleaseSRWLockShared(&g_vramLock);
}

// The crash report: the summary, the last 3 s sample by sample, then one sample every 5 s back to a minute.
static void LogVramHistory() {
    if (!g_vramStarted) return;
    LogVramSummary("DRED: ");
    int64_t now = QpcNow();
    AcquireSRWLockShared(&g_vramLock);
    long long n = g_vramN;
    for (long long back = 0; back < kVramKept && back < n; back++) {
        if (back >= 12 && back % 20 != 0) continue;
        const VramSample& s = g_vram[(n - 1 - back) % kVramKept];
        Log("DRED:   vram %7.1f ms: local %.0f / %.0f MB%s, shared %.0f / %.0f MB", -MsBefore(s.t, now), Mb(s.localUse),
            Mb(s.localBudget), s.localUse > s.localBudget ? " OVER" : "", Mb(s.sharedUse), Mb(s.sharedBudget));
    }
    ReleaseSRWLockShared(&g_vramLock);
}

static DWORD WINAPI VramThread(LPVOID p) {
    LUID luid = *(LUID*)p;
    delete (LUID*)p;
    using PFN_Factory = HRESULT(WINAPI*)(REFIID, void**);
    HMODULE dxgi = LoadLibraryW(L"dxgi.dll");
    PFN_Factory mk = dxgi ? (PFN_Factory)GetProcAddress(dxgi, "CreateDXGIFactory1") : nullptr;
    ComPtr<IDXGIFactory4> fac;
    ComPtr<IDXGIAdapter3> ad;
    if (!mk || FAILED(mk(IID_PPV_ARGS(&fac))) || FAILED(fac->EnumAdapterByLuid(luid, IID_PPV_ARGS(&ad)))) {
        Log("VRAM: cannot query the adapter, no video memory record");
        return 0;
    }
    bool over = false;
    int64_t lastSummary = QpcNow();
    while (!g_dredDumped) {
        DXGI_QUERY_VIDEO_MEMORY_INFO l = {}, s = {};
        if (SUCCEEDED(ad->QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &l)) &&
            SUCCEEDED(ad->QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL, &s))) {
            VramSample v = {QpcNow(), l.CurrentUsage, l.Budget, s.CurrentUsage, s.Budget};
            AcquireSRWLockExclusive(&g_vramLock);
            g_vram[g_vramN % kVramKept] = v;
            g_vramN++;
            g_vramPeakLocal = std::max(g_vramPeakLocal, v.localUse);
            g_vramPeakShared = std::max(g_vramPeakShared, v.sharedUse);
            if (v.localBudget) {
                g_vramMinBudget = std::min(g_vramMinBudget, v.localBudget);
                g_vramPeakRatio = std::max(g_vramPeakRatio, (double)v.localUse / v.localBudget);
            }
            bool nowOver = v.localBudget && v.localUse > v.localBudget;
            if (nowOver) g_vramOverMs += kVramPeriodMs;
            if (nowOver && !over) g_vramOverEpisodes++;
            over = nowOver;
            ReleaseSRWLockExclusive(&g_vramLock);
        }
        if (MsBefore(lastSummary, QpcNow()) >= 120000) {
            LogVramSummary("");
            lastSummary = QpcNow();
        }
        Sleep(kVramPeriodMs);
    }
    return 0;
}

static void StartVramMonitor(ID3D12Device* dev) {
    if (g_vramStarted.exchange(true)) return;
    LUID* luid = new LUID(dev->GetAdapterLuid());
    HANDLE h = CreateThread(nullptr, 0, VramThread, luid, 0, nullptr);
    if (h) CloseHandle(h);
    else delete luid;
}

static void DumpDredIfRemoved() {
    if (t_inDred) return;   // a crash inside DumpDred itself: the lock is already held
    ID3D12Fence* removed = nullptr;
    AcquireSRWLockShared(&g_dredLock);
    for (DredWatch* w : g_dredWatches)
        if (w->fence->GetCompletedValue() == UINT64_MAX) { removed = w->fence; break; }
    ReleaseSRWLockShared(&g_dredLock);
    if (removed) DumpDred(removed);
}

// Must run before the first device is created: DRED settings only apply to devices created afterwards.
static void EnableDred(HMODULE real) {
    using PFN_GetDebugInterface = HRESULT(WINAPI*)(REFIID, void**);
    PFN_GetDebugInterface f = real ? (PFN_GetDebugInterface)GetProcAddress(real, "D3D12GetDebugInterface") : nullptr;
    ComPtr<ID3D12DeviceRemovedExtendedDataSettings> s;
    HRESULT hr = f ? f(IID_PPV_ARGS(&s)) : E_FAIL;
    ComPtr<ID3D12DeviceRemovedExtendedDataSettings1> s1;
    if (SUCCEEDED(hr)) {
        s->SetAutoBreadcrumbsEnablement(D3D12_DRED_ENABLEMENT_FORCED_ON);
        s->SetPageFaultEnablement(D3D12_DRED_ENABLEMENT_FORCED_ON);
        if (SUCCEEDED(s.As(&s1))) s1->SetBreadcrumbContextEnablement(D3D12_DRED_ENABLEMENT_FORCED_ON);
    }
    Log("DRED: enable -> 0x%08lx (breadcrumbs, page faults, markers %s)", (unsigned long)hr, s1 ? "on" : "unavailable");
}

// D3D12CreateDevice returns the same device for the same adapter: watch each distinct one once.
static void WatchDeviceRemoval(IUnknown* unk) {
    ComPtr<ID3D12Device> dev;
    if (FAILED(unk->QueryInterface(IID_PPV_ARGS(&dev))) || !dev) return;
    AcquireSRWLockExclusive(&g_dredLock);
    bool known = false;
    for (DredWatch* w : g_dredWatches) known = known || w->dev == dev.Get();
    if (!known) {
        DredWatch* w = new DredWatch{dev.Get(), nullptr, CreateEventW(nullptr, FALSE, FALSE, nullptr), nullptr};
        bool ok = w->event && SUCCEEDED(dev->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&w->fence))) &&
                  SUCCEEDED(w->fence->SetEventOnCompletion(UINT64_MAX, w->event)) &&
                  RegisterWaitForSingleObject(&w->wait, w->event, OnDeviceRemoved, w, INFINITE, WT_EXECUTEONLYONCE);
        if (ok) {
            g_dredWatches.push_back(w);
            Log("DRED: watching device %p for removal", (void*)dev.Get());
            StartVramMonitor(dev.Get());
        } else {
            Log("DRED: could not watch device %p", (void*)dev.Get());
            if (w->fence) w->fence->Release();
            if (w->event) CloseHandle(w->event);
            delete w;
        }
    }
    ReleaseSRWLockExclusive(&g_dredLock);
}

using PFN_CreateDevice = HRESULT(WINAPI*)(IUnknown*, D3D_FEATURE_LEVEL, REFIID, void**);
using PFN_EnableExperimental = HRESULT(WINAPI*)(UINT, const IID*, void*, UINT*);
static PFN_CreateDevice g_realCreateDevice = nullptr;
static INIT_ONCE g_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK InitFn(PINIT_ONCE, PVOID, PVOID*) {
    wchar_t dir[MAX_PATH];
    GetModuleFileNameW(g_self, dir, MAX_PATH);
    wchar_t* slash = wcsrchr(dir, L'\\');
    if (slash) slash[1] = 0;          // keep the directory incl. trailing backslash
    swprintf(g_iniPath, MAX_PATH, L"%lsd3d12_proxy.ini", dir);
    swprintf(g_logPath, MAX_PATH, L"%lsd3d12_proxy.log", dir);
    swprintf(g_dumpDir, MAX_PATH, L"%lsd3d12_proxy_dump\\", dir);
    swprintf(g_replDir, MAX_PATH, L"%lsd3d12_proxy_replace\\", dir);
    DeleteFileW(g_logPath);

    g_cfg.installHooks = GetPrivateProfileIntW(L"Settings", L"InstallHooks", g_cfg.installHooks, g_iniPath);
    g_cfg.dump = GetPrivateProfileIntW(L"Settings", L"Dump", g_cfg.dump, g_iniPath);
    g_cfg.replace = GetPrivateProfileIntW(L"Settings", L"Replace", g_cfg.replace, g_iniPath);
    g_cfg.autoPatch = GetPrivateProfileIntW(L"Settings", L"AutoPatch", g_cfg.autoPatch, g_iniPath);
    g_cfg.cachePatches = GetPrivateProfileIntW(L"Settings", L"CachePatches", g_cfg.cachePatches, g_iniPath);
    g_cfg.hookLibraries = GetPrivateProfileIntW(L"Settings", L"HookLibraries", g_cfg.hookLibraries, g_iniPath);
    g_cfg.hookStreams = GetPrivateProfileIntW(L"Settings", L"HookStreams", g_cfg.hookStreams, g_iniPath);
    g_cfg.allowUnsigned = GetPrivateProfileIntW(L"Settings", L"AllowUnsigned", g_cfg.allowUnsigned, g_iniPath);
    g_cfg.audit = GetPrivateProfileIntW(L"Settings", L"Audit", g_cfg.audit, g_iniPath);
    g_cfg.dred = GetPrivateProfileIntW(L"Settings", L"Dred", g_cfg.dred, g_iniPath);
    g_cfg.syncTiles = GetPrivateProfileIntW(L"Settings", L"SyncTiles", g_cfg.syncTiles, g_iniPath);
    g_cfg.serializeQueues = GetPrivateProfileIntW(L"Settings", L"SerializeQueues", g_cfg.serializeQueues, g_iniPath);
    wchar_t hideList[256] = L"";
    GetPrivateProfileStringW(L"Settings", L"HideCaps", L"", hideList, 256, g_iniPath);
    g_cfg.hideCaps = ParseHideCaps(hideList);
    g_inj.mask = GetPrivateProfileIntW(L"Flight", L"InjectBarriers", 0, g_iniPath) & 31;
    g_inj.mode = GetPrivateProfileIntW(L"Flight", L"InjectMode", 1, g_iniPath) & 3;
    if (!g_inj.mode) g_inj.mode = 1;
    wchar_t scopeList[512];
    GetPrivateProfileStringW(L"Flight", L"InjectScopes", L"", scopeList, 512, g_iniPath);
    ParseScopes(scopeList);
    bool oldBarrierKeys = GetPrivateProfileIntW(L"Settings", L"GlobalBarriers", -1, g_iniPath) != -1;
    std::fill(std::begin(g_capSupported), std::end(g_capSupported), -1);
    if (g_cfg.audit) {
        swprintf(g_auditPath, MAX_PATH, L"%lsd3d12_proxy_audit.txt", dir);
        DeleteFileW(g_auditPath);
    }
    wchar_t dumpList[1024];
    GetPrivateProfileStringW(L"Settings", L"DumpShaders", L"", dumpList, 1024, g_iniPath);
    ParseDumpHashes(dumpList);
    if (g_cfg.dump || !g_dumpHashes.empty()) CreateDirectoryW(g_dumpDir, nullptr);
    if (g_cfg.replace || (g_cfg.autoPatch && g_cfg.cachePatches)) CreateDirectoryW(g_replDir, nullptr);
    AddVectoredExceptionHandler(1, CrashLogger);

    ResolveFwd();
    HMODULE real = g_realMod;
    if (real) g_realCreateDevice = (PFN_CreateDevice)GetProcAddress(real, "D3D12CreateDevice");
    Log("d3d12_proxy init: real d3d12 %p, installHooks=%d dump=%d replace=%d autoPatch=%d cachePatches=%d hookLibraries=%d hookStreams=%d allowUnsigned=%d audit=%d dred=%d syncTiles=%d serializeQueues=%d hideCaps=0x%x injectBarriers=%d injectMode=%d",
        (void*)real, g_cfg.installHooks, g_cfg.dump, g_cfg.replace, g_cfg.autoPatch, g_cfg.cachePatches,
        g_cfg.hookLibraries, g_cfg.hookStreams, g_cfg.allowUnsigned, g_cfg.audit, g_cfg.dred, g_cfg.syncTiles,
        g_cfg.serializeQueues, g_cfg.hideCaps, g_inj.mask, g_inj.mode);
    if (!g_dumpHashes.empty()) Log("DumpShaders: watching %zu shader hash(es)", g_dumpHashes.size());
    if (g_inj.mask) Log("InjectScopes: %ls", g_scopes.empty() ? L"(everywhere)" : scopeList);
    if (oldBarrierKeys)
        Log("GlobalBarriers, BarrierPasses and BarrierKinds are no longer read: use InjectBarriers, InjectScopes and InjectMode in [Flight]");
    if (g_cfg.dred) EnableDred(real);
    if (g_cfg.allowUnsigned && real) {
        PFN_EnableExperimental f = (PFN_EnableExperimental)GetProcAddress(real, "D3D12EnableExperimentalFeatures");
        if (f) {
            HRESULT hr = f(1, &kExperimentalShaderModels, nullptr, nullptr);
            Log("D3D12EnableExperimentalFeatures(ExperimentalShaderModels) -> 0x%08lx", (unsigned long)hr);
        }
    }
    return TRUE;
}

extern "C" HRESULT WINAPI Proxy_D3D12CreateDevice(IUnknown* adapter, D3D_FEATURE_LEVEL fl, REFIID riid,
                                                  void** ppDevice) {
    InitOnceExecuteOnce(&g_once, InitFn, nullptr, nullptr);
    if (!g_realCreateDevice) return E_FAIL;
    HRESULT hr = g_realCreateDevice(adapter, fl, riid, ppDevice);
    Log("D3D12CreateDevice -> 0x%08lx (riid {%08lx-...})", (unsigned long)hr, (unsigned long)riid.Data1);
    if (g_cfg.installHooks && SUCCEEDED(hr) && ppDevice && *ppDevice) InstallDeviceHooks((IUnknown*)*ppDevice);
    if (g_cfg.dred && SUCCEEDED(hr) && ppDevice && *ppDevice) WatchDeviceRemoval((IUnknown*)*ppDevice);
    return hr;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = (HMODULE)h;
        DisableThreadLibraryCalls(h);
        // Marker proving the proxy was loaded at all (independent of any later init).
        wchar_t p[MAX_PATH];
        GetModuleFileNameW(g_self, p, MAX_PATH);
        wchar_t* sl = wcsrchr(p, L'\\');
        if (sl) { wcscpy_s(sl + 1, p + MAX_PATH - (sl + 1), L"d3d12_proxy_loaded.txt"); }
        HANDLE f = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE) {
            char msg[64];
            int len = wsprintfA(msg, "proxy loaded, pid %lu\r\n", GetCurrentProcessId());
            DWORD wr; WriteFile(f, msg, len, &wr, nullptr); CloseHandle(f);
        }
        ResolveFwd();  // stubs must work even if the game calls another export first
    } else if (reason == DLL_PROCESS_DETACH && g_cfg.audit) {
        // Final report. Other threads may already be gone while holding the lock: never wait for it.
        if (TryAcquireSRWLockExclusive(&g_auditLock)) {
            WriteAuditReportLocked();
            ReleaseSRWLockExclusive(&g_auditLock);
        }
    }
    return TRUE;
}
