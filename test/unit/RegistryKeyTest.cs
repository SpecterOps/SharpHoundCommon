using System;
using System.Runtime.Versioning;
using Microsoft.Win32;
using SharpHoundCommonLib;
using Xunit;

namespace CommonLibTest {
    public class RegistryKeyTest {
        [WindowsOnlyFact]
        [SupportedOSPlatform("windows")]
        public void TryReadValue_DistinguishesMissingKeyFromMissingValue() {
            using var key = new SHRegistryKey(RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default));
            var missingName = Guid.NewGuid().ToString();

            Assert.True(key.TryReadValue("SYSTEM", missingName, out var missingValue));
            Assert.Null(missingValue);
            Assert.False(key.TryReadValue($@"SYSTEM\{missingName}\Child", "Value", out var valueFromMissingKey));
            Assert.Null(valueFromMissingKey);
        }
    }
}
