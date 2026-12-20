using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace CaesarWatchdog
{
    internal static class WatchdogDacl
    {
        private const uint SDDL_REVISION_1 = 1;
        private const uint DACL_SECURITY_INFORMATION = 0x00000004;
        private const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string stringSecurityDescriptor,
            uint stringSDRevision,
            out IntPtr securityDescriptor,
            out uint securityDescriptorSize);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SetKernelObjectSecurity(
            IntPtr handle,
            uint securityInformation,
            IntPtr securityDescriptor);

        public static bool TryHardenProcessDacl(bool serviceStrictMode, out string error)
        {
            error = "";
            IntPtr pSd = IntPtr.Zero;
            try
            {
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    if (!identity.IsSystem)
                    {
                        var principal = new WindowsPrincipal(identity);
                        if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
                        {
                            error = "Not running as SYSTEM or Administrator.";
                            return false;
                        }
                    }
                }

                // В строгом сервисном режиме даже NT AUTHORITY\SYSTEM (SY) не получает VM_WRITE / VM_READ /
                // CREATE_THREAD / SUSPEND_RESUME / WRITE_DAC (только Query + Synchronize + Terminate для SCM),
                // чтобы сторонние OEM-службы под SYSTEM без SeDebugPrivilege получали отказ при широком OpenProcess.
                string sddl = serviceStrictMode
                    ? "D:P(A;;0x00121401;;;SY)(A;;0x00121000;;;BA)"
                    : "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

                if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, out pSd, out _))
                {
                    error = $"ConvertStringSecurityDescriptorToSecurityDescriptorW failed: Win32={Marshal.GetLastWin32Error()}";
                    return false;
                }

                if (!SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, pSd))
                {
                    error = $"SetKernelObjectSecurity failed: Win32={Marshal.GetLastWin32Error()}";
                    return false;
                }

                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
            finally
            {
                if (pSd != IntPtr.Zero)
                    LocalFree(pSd);
            }
        }
    }
}
