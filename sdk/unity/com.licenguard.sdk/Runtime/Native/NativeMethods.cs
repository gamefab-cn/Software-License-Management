using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using LicenGuard.Unity.Json;
using Microsoft.Win32.SafeHandles;

[assembly: InternalsVisibleTo("LicenGuard.Unity.NativeTests")]

namespace LicenGuard.Unity.Native
{
    internal sealed class NativeClientHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public NativeClientHandle() : base(true)
        {
        }

        internal NativeClientHandle(IntPtr preexistingHandle) : base(true)
        {
            SetHandle(preexistingHandle);
        }

        protected override bool ReleaseHandle()
        {
            NativeMethods.lg_client_destroy(handle);
            return true;
        }
    }

    internal static class NativeMethods
    {
        private const string LibName = "licenguard_core";

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_version();

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern void lg_free_string(IntPtr ptr);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern void lg_free_bytes(IntPtr ptr, UIntPtr len);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_client_create(byte[] configJsonUtf8, out IntPtr outErrJson);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern void lg_client_destroy(IntPtr handle);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_try_load_cached_license(NativeClientHandle handle);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_import_offline_license(NativeClientHandle handle, byte[] licPemOrTokenUtf8);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_validate_and_load_token(
            NativeClientHandle handle,
            byte[] rawOrPemTokenUtf8,
            byte[] expectedNonceUtf8,
            int hasServerNow,
            long serverNowUnix);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_export_machine_request_json(NativeClientHandle handle);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_deactivate_offline_json(NativeClientHandle handle);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_begin_activate_online(NativeClientHandle handle, byte[] licenseKeyUtf8);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_complete_activate_online(NativeClientHandle handle, byte[] envelopeJsonUtf8);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_begin_heartbeat(NativeClientHandle handle);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_complete_heartbeat(NativeClientHandle handle, byte[] envelopeJsonUtf8);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_heartbeat_offline_fallback(NativeClientHandle handle);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_begin_deactivate_online(NativeClientHandle handle);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_complete_deactivate_online(NativeClientHandle handle, byte[] envelopeJsonUtf8);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_get_status(NativeClientHandle handle);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_has_feature(NativeClientHandle handle, byte[] featureKeyUtf8);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_try_get_quota(NativeClientHandle handle, byte[] quotaKeyUtf8);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_check_quota(NativeClientHandle handle, byte[] quotaKeyUtf8, long currentUsage);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_derive_feature_key(
            NativeClientHandle handle,
            byte[] featureKeyUtf8,
            byte[] contextUtf8);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_unseal_protected_blob(
            NativeClientHandle handle,
            byte[] featureKeyUtf8,
            byte[] contextUtf8,
            byte[] blobPtr,
            UIntPtr blobLen,
            out IntPtr outPtr,
            out UIntPtr outLen);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_compute_factor_hash(
            byte[] productCodeUtf8,
            byte[] factorNameUtf8,
            byte[] rawValueUtf8);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_verify_response_envelope_standalone(
            byte[] keyringJsonUtf8,
            byte[] envelopeJsonUtf8,
            byte[] expectedNonceUtf8);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_verify_token_standalone(
            byte[] keyringJsonUtf8,
            byte[] rawOrPemTokenUtf8);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr lg_set_test_overrides(
            NativeClientHandle handle,
            int hasClock,
            long clockUnix,
            byte[] fpFactorsJsonUtf8);

        internal static byte[] ToUtf8NullTerminated(string value)
        {
            if (value == null)
            {
                return null;
            }
            int byteCount = Encoding.UTF8.GetByteCount(value);
            byte[] buffer = new byte[byteCount + 1];
            Encoding.UTF8.GetBytes(value, 0, value.Length, buffer, 0);
            buffer[byteCount] = 0;
            return buffer;
        }

        internal static string PtrToUtf8StringAndFree(IntPtr ptr)
        {
            if (ptr == IntPtr.Zero)
            {
                return null;
            }
            try
            {
                int len = 0;
                while (Marshal.ReadByte(ptr, len) != 0)
                {
                    len++;
                }
                if (len == 0)
                {
                    return string.Empty;
                }
                byte[] buffer = new byte[len];
                Marshal.Copy(ptr, buffer, 0, len);
                return Encoding.UTF8.GetString(buffer);
            }
            finally
            {
                lg_free_string(ptr);
            }
        }

        internal static object UnwrapResult(IntPtr jsonPtr)
        {
            string json = PtrToUtf8StringAndFree(jsonPtr);
            if (string.IsNullOrEmpty(json))
            {
                throw new LicenseException(NativeErrorCodes.InternalError, "Empty response from native library");
            }
            Dictionary<string, object> obj = SimpleJson.ParseObject(json);
            if (SimpleJson.GetBool(obj, "ok", false))
            {
                return obj.TryGetValue("data", out var data) ? data : null;
            }
            string code = SimpleJson.GetString(obj, "code", NativeErrorCodes.InternalError);
            string msg = SimpleJson.GetString(obj, "message", "Native call failed");
            throw new LicenseException(code, msg);
        }
    }
}
