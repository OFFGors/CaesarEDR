using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace BlindStealthEval;

internal sealed record SelfProcessContext(int ProcessId, bool IsElevated);

internal sealed class SafeVirtualAllocHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public nuint RegionSize { get; private set; }

    private SafeVirtualAllocHandle() : base(ownsHandle: true)
    {
    }

    public static SafeVirtualAllocHandle AllocateReadWrite(nuint sizeBytes)
    {
        if (sizeBytes == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(sizeBytes), "Allocation size must be positive.");
        }

        IntPtr ptr = NativeMethods.VirtualAlloc(
            IntPtr.Zero,
            sizeBytes,
            NativeMethods.MEM_COMMIT | NativeMethods.MEM_RESERVE,
            NativeMethods.PAGE_READWRITE);

        if (ptr == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "VirtualAlloc failed.");
        }

        var safeHandle = new SafeVirtualAllocHandle();
        safeHandle.SetHandle(ptr);
        safeHandle.RegionSize = sizeBytes;
        return safeHandle;
    }

    public void WriteBytes(ReadOnlySpan<byte> source)
    {
        ObjectDisposedException.ThrowIf(IsClosed || IsInvalid, this);
        if ((nuint)source.Length > RegionSize)
        {
            throw new ArgumentOutOfRangeException(nameof(source), "Source exceeds allocated native region.");
        }

        // Copy via pinned managed buffer or Marshal.Copy without requiring unsafe blocks.
        byte[] temp = source.ToArray();
        try
        {
            Marshal.Copy(temp, 0, handle, temp.Length);
        }
        finally
        {
            Array.Clear(temp, 0, temp.Length);
        }
    }

    public byte[] ReadAndTransformXor(int length, ReadOnlySpan<byte> xorKey)
    {
        ObjectDisposedException.ThrowIf(IsClosed || IsInvalid, this);
        if (length < 0 || (nuint)length > RegionSize)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Requested length exceeds allocated native region.");
        }

        if (xorKey.IsEmpty)
        {
            throw new ArgumentException("XOR key cannot be empty.", nameof(xorKey));
        }

        byte[] output = new byte[length];
        Marshal.Copy(handle, output, 0, length);

        for (int i = 0; i < output.Length; i++)
        {
            output[i] ^= xorKey[i % xorKey.Length];
        }

        return output;
    }

    protected override bool ReleaseHandle()
    {
        if (handle == IntPtr.Zero)
        {
            return true;
        }

        if (RegionSize > 0)
        {
            NativeMethods.RtlZeroMemory(handle, RegionSize);
        }

        return NativeMethods.VirtualFree(handle, UIntPtr.Zero, NativeMethods.MEM_RELEASE);
    }
}

internal sealed class SafeTokenHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    private SafeTokenHandle() : base(ownsHandle: true)
    {
    }

    protected override bool ReleaseHandle()
    {
        return NativeMethods.CloseHandle(handle);
    }
}

internal static class NativeProcessInspector
{
    public static SelfProcessContext QuerySelfContext()
    {
        IntPtr currentProcess = NativeMethods.GetCurrentProcess();
        if (!NativeMethods.OpenProcessToken(currentProcess, NativeMethods.TOKEN_QUERY, out SafeTokenHandle tokenHandle))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken failed on current process.");
        }

        using (tokenHandle)
        {
            int structSize = Marshal.SizeOf<NativeMethods.TOKEN_ELEVATION>();
            IntPtr buffer = Marshal.AllocHGlobal(structSize);
            try
            {
                if (!NativeMethods.GetTokenInformation(
                        tokenHandle,
                        NativeMethods.TokenElevationClass,
                        buffer,
                        (uint)structSize,
                        out _))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenElevation) failed.");
                }

                var elevation = Marshal.PtrToStructure<NativeMethods.TOKEN_ELEVATION>(buffer);
                return new SelfProcessContext(Environment.ProcessId, elevation.TokenIsElevated != 0);
            }
            finally
            {
                NativeMethods.RtlZeroMemory(buffer, (nuint)structSize);
                Marshal.FreeHGlobal(buffer);
            }
        }
    }
}

internal static partial class NativeMethods
{
    internal const uint MEM_COMMIT = 0x1000;
    internal const uint MEM_RESERVE = 0x2000;
    internal const uint MEM_RELEASE = 0x8000;
    internal const uint PAGE_READWRITE = 0x04;
    internal const uint TOKEN_QUERY = 0x0008;
    internal const int TokenElevationClass = 20;

    [StructLayout(LayoutKind.Sequential)]
    internal struct TOKEN_ELEVATION
    {
        public uint TokenIsElevated;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static extern IntPtr VirtualAlloc(
        IntPtr lpAddress,
        nuint dwSize,
        uint flAllocationType,
        uint flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool VirtualFree(
        IntPtr lpAddress,
        UIntPtr dwSize,
        uint dwFreeType);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static extern void RtlZeroMemory(
        IntPtr destination,
        nuint length);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool OpenProcessToken(
        IntPtr processHandle,
        uint desiredAccess,
        out SafeTokenHandle tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetTokenInformation(
        SafeTokenHandle tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);
}
