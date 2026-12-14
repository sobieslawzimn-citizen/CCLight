using System;
using System.Runtime.InteropServices;

namespace CClight.Junk
{
    /// <summary>
    /// P/Invoke wrapper for querying and emptying the Windows Recycle Bin safely.
    /// </summary>
    public static class RecycleBinHelper
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct SHQUERYRBINFO
        {
            public int cbSize;
            public long i64Size;
            public long i64NumItems;
        }

        private const uint SHERB_NOCONFIRMATION = 0x00000001;
        private const uint SHERB_NOPROGRESSUI = 0x00000002;
        private const uint SHERB_NOSOUND = 0x00000004;

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHQueryRecycleBinW(string pszRootPath, ref SHQUERYRBINFO pSHQueryRBInfo);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHEmptyRecycleBinW(IntPtr hwnd, string pszRootPath, uint dwFlags);

        public static bool TryQueryRecycleBin(out long sizeBytes, out long itemCount)
        {
            sizeBytes = 0;
            itemCount = 0;

            try
            {
                var info = new SHQUERYRBINFO
                {
                    cbSize = Marshal.SizeOf(typeof(SHQUERYRBINFO))
                };

                int hr = SHQueryRecycleBinW(null, ref info);
                if (hr == 0)
                {
                    sizeBytes = info.i64Size < 0 ? 0 : info.i64Size;
                    itemCount = info.i64NumItems < 0 ? 0 : info.i64NumItems;
                    return true;
                }
            }
            catch
            {
                // Ignore if Shell query fails in restricted environments.
            }

            return false;
        }

        public static bool EmptyRecycleBin(out int hresult)
        {
            hresult = 0;
            try
            {
                hresult = SHEmptyRecycleBinW(
                    IntPtr.Zero,
                    null,
                    SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);

                // S_OK (0) or E_UNEXPECTED (-2147418113) when already empty.
                return hresult == 0;
            }
            catch (Exception ex)
            {
                hresult = ex.HResult;
                return false;
            }
        }
    }
}
