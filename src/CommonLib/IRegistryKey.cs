using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace SharpHoundCommonLib {
    public interface IRegistryKey: IDisposable {
        public object GetValue(string subkey, string name);
        public string[] GetSubKeyNames();
    }

    public class SHRegistryKey : IRegistryKey {
        private const int ErrorSuccess = 0;
        internal const int ErrorFileNotFound = 2;
        private const int ErrorPathNotFound = 3;
        private const int ErrorAccessDenied = 5;
        private const int ErrorBadImpersonationLevel = 1346;
        private readonly RegistryKey _currentKey;
        
        public SHRegistryKey(RegistryKey registryKey) {
            _currentKey = registryKey;
        }

        public object GetValue(string subkey, string name) {
            using (var key = _currentKey.OpenSubKey(subkey)) {
                return key?.GetValue(name);
            }
        }

        // OpenSubKey can return null for other Win32 errors. Use the native status to confirm absence.
        internal bool TryReadValue(string subkey, string name, out object value) {
            var view = _currentKey.View;
            var status = RegOpenKeyEx(_currentKey.Handle, subkey, 0, (int)RegistryRights.ReadKey | (int)view, out var handle);
            using (handle) {
                switch (status) {
                    case ErrorSuccess:
                        using (var key = RegistryKey.FromHandle(handle, view)) {
                            value = key.GetValue(name);
                            return true;
                        }
                    case ErrorFileNotFound:
                    case ErrorPathNotFound:
                        value = null;
                        return false;
                    case ErrorAccessDenied:
                    case ErrorBadImpersonationLevel:
                        throw new SecurityException(new Win32Exception(status).Message);
                    default:
                        throw new Win32Exception(status);
                }
            }
        }

        [DllImport("advapi32.dll", EntryPoint = "RegOpenKeyExW", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RegOpenKeyEx(SafeRegistryHandle key, string subkey, int options, int desiredAccess,
            out SafeRegistryHandle result);

        public string[] GetSubKeyNames() => _currentKey.GetSubKeyNames();

        public void Dispose() {
            _currentKey.Dispose();
        }
    }
}
