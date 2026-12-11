using System;
using System.Globalization;
using System.IO;
using System.Security;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using SharpHoundCommonLib.Processors;

namespace SharpHoundCommonLib {
    public interface IRegistryAccessor {
        public RegistryResult GetRegistryKeyData(string target, string subkey, string subvalue);
        public IRegistryKey OpenRemoteRegistry(string target);
        public Task<IRegistryKey> Connect(RegistryHive hive, string machineName);
    }

    public class RegistryAccessor : IRegistryAccessor {
        // Normalize both missing-key Win32 statuses to ERROR_FILE_NOT_FOUND in FailureReason.
        internal static readonly string MissingKeyFailureReason =
            SHRegistryKey.ErrorFileNotFound.ToString(CultureInfo.InvariantCulture);
        private readonly ILogger _log;
        private readonly AdaptiveTimeout _adaptiveTimeout;

        public RegistryAccessor(ILogger log = null) {
            _log = log ?? Logging.LogProvider.CreateLogger(nameof(RegistryAccessor));
            _adaptiveTimeout = new AdaptiveTimeout(maxTimeout: TimeSpan.FromSeconds(10), _log);
        }
        
        public RegistryResult GetRegistryKeyData(string target, string subkey, string subvalue) {
            var data = new RegistryResult();

            try {
                using (var baseKey = ConnectToRegistry(RegistryHive.LocalMachine, target).GetAwaiter().GetResult()) {
                    if (!baseKey.TryReadValue(subkey, subvalue, out var value)) {
                        data.FailureReason = MissingKeyFailureReason;
                    }
                    data.Value = value;
                    // The lookup completed. Callers can use the reason to distinguish an absent key from an absent value.
                    data.Collected = true;
                }
            } 
            catch (IOException e) {
                _log.LogDebug(e, "Error getting data from registry for {Target}: {RegSubKey}:{RegValue}",
                    target, subkey, subvalue);
                data.FailureReason = "Target machine was not found or not connectable";
            } 
            catch (SecurityException e) {
                _log.LogDebug(e, "Error getting data from registry for {Target}: {RegSubKey}:{RegValue}",
                  target, subkey, subvalue);
                data.FailureReason = "User does not have the proper permissions to perform this operation";
            }
            catch (UnauthorizedAccessException e) {
                _log.LogDebug(e, "Error getting data from registry for {Target}: {RegSubKey}:{RegValue}",
                  target, subkey, subvalue);
                data.FailureReason = "User does not have the necessary registry rights";
            }
            catch (Exception e) {
                _log.LogDebug(e, "Error getting data from registry for {Target}: {RegSubKey}:{RegValue}",
                  target, subkey, subvalue);
                data.FailureReason = e.Message;
            }

            return data;
        }

        public IRegistryKey OpenRemoteRegistry(string target) {
            return Connect(RegistryHive.LocalMachine, target).GetAwaiter().GetResult();
        }

        /// <summary>
        ///     Gets a handle to a remote registry.
        /// </summary>
        /// <param name="hive"></param>
        /// <param name="machineName"></param>
        /// <returns></returns>
        /// <exception cref="TimeoutException"></exception>
        /// <exception cref="ArgumentException"></exception>
        /// <exception cref="System.IO.IOException"></exception>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="System.Security.SecurityException"></exception>
        /// <exception cref="UnauthorizedAccessException"></exception>
        public async Task<IRegistryKey> Connect(RegistryHive hive, string machineName) {
            return await ConnectToRegistry(hive, machineName);
        }

        private async Task<SHRegistryKey> ConnectToRegistry(RegistryHive hive, string machineName) {
            var remoteKey = await _adaptiveTimeout.ExecuteWithTimeout((_) => RegistryKey.OpenRemoteBaseKey(hive, machineName));
            if (remoteKey.IsSuccess)
                return new SHRegistryKey(remoteKey.Value);
            throw new TimeoutException($"Failed to connect to registry on {machineName}: {remoteKey.Error}");
        }
    }
}
