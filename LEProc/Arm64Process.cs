using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using LECommonLibrary;

namespace LEProc
{
    internal static class Arm64Process
    {
        private const ushort IMAGE_FILE_MACHINE_ARM64 = 0xaa64;
        private const uint LE_ARM64_HOOK_IME = 0x00000001;
        private const uint LE_ARM64_HOOK_LCID = 0x00000002;
        private const uint ERROR_FILE_NOT_FOUND = 2;
        private const uint ERROR_GEN_FAILURE = 31;

        internal static bool TryStart(LoaderWrapper wrapper, out uint result)
        {
            result = 0;
            if (wrapper.DebugMode || !IsNativeArm64Host())
                return false;

            var applicationName = (wrapper.ApplicationName ?? string.Empty).Trim('"');
            if (PEFileReader.GetPEType(applicationName) != LECommonLibrary.PEType.X32)
                return false;

            var baseDirectory = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            var hookPath = Path.Combine(baseDirectory ?? string.Empty, "LEArm64", "LEArm64Hook.dll");
            if (!File.Exists(hookPath))
            {
                result = ERROR_FILE_NOT_FOUND;
                return true;
            }

            var config = new LE_ARM64_CONFIG
            {
                Size = (uint)Marshal.SizeOf(typeof(LE_ARM64_CONFIG)),
                Version = 1,
                CodePage = wrapper.AnsiCodePage,
                LocaleId = wrapper.LocaleID,
                TimeZoneBias = wrapper.TimezoneBias,
                Flags = LE_ARM64_HOOK_IME | LE_ARM64_HOOK_LCID,
                HookDllPath = hookPath
            };

            try
            {
                var nativeResult = LeCreateProcessArm64(
                    ref config,
                    applicationName,
                    wrapper.CommandLine,
                    wrapper.CurrentDirectory,
                    0,
                    IntPtr.Zero,
                    out var processInformation,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero);

                result = nativeResult;
                if (nativeResult == 0)
                {
                    WaitForSingleObject(processInformation.hProcess, INFINITE);
                    CloseHandle(processInformation.hProcess);
                    CloseHandle(processInformation.hThread);
                }

                return true;
            }
            catch (DllNotFoundException)
            {
                result = ERROR_FILE_NOT_FOUND;
                return true;
            }
            catch (EntryPointNotFoundException)
            {
                result = ERROR_GEN_FAILURE;
                return true;
            }
        }

        private static bool IsNativeArm64Host()
        {
            ushort processMachine;
            ushort nativeMachine;
            return IsWow64Process2(GetCurrentProcess(), out processMachine, out nativeMachine) &&
                   nativeMachine == IMAGE_FILE_MACHINE_ARM64;
        }

        [DllImport("LoaderDll.dll", CharSet = CharSet.Unicode, CallingConvention = CallingConvention.StdCall)]
        private static extern uint LeCreateProcessArm64(
            ref LE_ARM64_CONFIG config,
            [MarshalAs(UnmanagedType.LPWStr)] string applicationName,
            [MarshalAs(UnmanagedType.LPWStr)] string commandLine,
            [MarshalAs(UnmanagedType.LPWStr)] string currentDirectory,
            uint creationFlags,
            IntPtr startupInfo,
            out LoaderWrapper.PROCESS_INFORMATION processInformation,
            IntPtr processAttributes,
            IntPtr threadAttributes,
            IntPtr environment,
            IntPtr token);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsWow64Process2(
            IntPtr process,
            out ushort processMachine,
            out ushort nativeMachine);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        private const uint INFINITE = 0xffffffff;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct LE_ARM64_CONFIG
        {
            internal uint Size;
            internal uint Version;
            internal uint CodePage;
            internal uint LocaleId;
            internal int TimeZoneBias;
            internal uint Flags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] internal string HookDllPath;
        }
    }
}
