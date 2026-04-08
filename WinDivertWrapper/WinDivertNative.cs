using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace WinDivertWrapper
{
    public enum WinDivertLayer : uint
    {
        Network = 0,
        NetworkForward = 1,
        Flow = 2,
        Socket = 3,
        Reflect = 4
    }

    [Flags]
    public enum WinDivertFlags : ulong
    {
        None = 0,
        Sniff = 0x0001,
        Drop = 0x0002,
        RecvOnly = 0x0004,
        ReadOnly = 0x0004,
        SendOnly = 0x0008,
        WriteOnly = 0x0008,
        NoInstall = 0x0010,
        Fragments = 0x0020
    }

    [StructLayout(LayoutKind.Explicit, Size = 80)]
    public unsafe struct WinDivertAddress
    {
        [FieldOffset(0)] public long Timestamp;

        [FieldOffset(8)] private uint bitField;

        [FieldOffset(12)] public uint Reserved2;

        [FieldOffset(16)] public WinDivertDataNetwork Network;
        [FieldOffset(16)] public WinDivertDataFlow Flow;
        [FieldOffset(16)] public WinDivertDataSocket Socket;
        [FieldOffset(16)] public WinDivertDataReflect Reflect;

        [FieldOffset(16)]
        public fixed byte Reserved3[64];

        // --- Bit-field Properties ---
        public byte Layer
        {
            readonly get => (byte)(bitField & 0xFF);
            set => bitField = (bitField & ~0xFFu) | (value & 0xFFu);
        }

        public byte Event
        {
            readonly get => (byte)((bitField >> 8) & 0xFF);
            set => bitField = (bitField & ~0xFF00u) | ((uint)value << 8);
        }

        public readonly bool Sniffed => (bitField & 0x00010000) != 0;

        public bool Outbound
        {
            readonly get => (bitField & 0x00020000) != 0;
            set => bitField = value ? (bitField | 0x00020000) : (bitField & ~0x00020000u);
        }

        public readonly bool Loopback => (bitField & 0x00040000) != 0;
        public readonly bool Impostor => (bitField & 0x00080000) != 0;

        public bool IPv6
        {
            readonly get => (bitField & 0x00100000) != 0;
            set => bitField = value ? (bitField | 0x00100000) : (bitField & ~0x00100000u);
        }

        public readonly bool IPChecksum => (bitField & 0x00200000) != 0;
        public readonly bool TCPChecksum => (bitField & 0x00400000) != 0;
        public readonly bool UDPChecksum => (bitField & 0x00800000) != 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WinDivertDataNetwork
    {
        public uint IfIdx;
        public uint SubIfIdx;
    }

    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct WinDivertDataFlow
    {
        public ulong EndpointId;
        public ulong ParentEndpointId;
        public uint ProcessId;
        public fixed uint LocalAddr[4];  // Fixed buffer: No TypeLoadException
        public fixed uint RemoteAddr[4]; // Fixed buffer: No TypeLoadException
        public ushort LocalPort;
        public ushort RemotePort;
        public byte Protocol;
    }

    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct WinDivertDataSocket
    {
        public ulong EndpointId;
        public ulong ParentEndpointId;
        public uint ProcessId;
        public fixed uint LocalAddr[4];  // Fixed buffer: No TypeLoadException
        public fixed uint RemoteAddr[4]; // Fixed buffer: No TypeLoadException
        public ushort LocalPort;
        public ushort RemotePort;
        public byte Protocol;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WinDivertDataReflect
    {
        public long Timestamp;
        public uint ProcessId;
        public WinDivertLayer Layer;
        public ulong Flags;
        public short Priority;
    }

    public static class WinDivertNative
    {
        private const string DllName = "WinDivert.dll";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        public static extern IntPtr WinDivertOpen(
            [MarshalAs(UnmanagedType.LPStr)] string filter,
            WinDivertLayer layer,
            short priority,
            WinDivertFlags flags);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        public static extern bool WinDivertRecv(
            IntPtr handle,
            IntPtr pPacket,
            uint packetLen,
            out uint pRecvLen,
            ref WinDivertAddress pAddr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        public static extern bool WinDivertRecvEx(
            IntPtr handle,
            IntPtr pPacket,
            uint packetLen,
            out uint pRecvLen,
            ulong flags,
            ref WinDivertAddress pAddr,
            ref uint pAddrLen,
            ref NativeOverlapped lpOverlapped);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        public static extern bool WinDivertSend(
            IntPtr handle,
            IntPtr pPacket,
            uint packetLen,
            out uint pSendLen,
            ref WinDivertAddress pAddr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        public static extern bool WinDivertSendEx(
            IntPtr handle,
            IntPtr pPacket,
            uint packetLen,
            out uint pSendLen,
            ulong flags,
            ref WinDivertAddress pAddr,
            uint addrLen,
            ref NativeOverlapped lpOverlapped);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        public static extern bool WinDivertClose(IntPtr handle);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
        public static extern bool WinDivertHelperCalcChecksums(
            IntPtr pPacket,
            uint packetLen,
            ref WinDivertAddress pAddr,
            ulong flags);
    }
}