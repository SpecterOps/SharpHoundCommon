using System;

namespace SharpHoundCommonLib.Enums
{
    /// <summary>
    /// <c>systemFlags</c> bits as they apply to crossRef objects in the Partitions container.
    /// Values from https://learn.microsoft.com/en-us/windows/win32/adschema/a-systemflags, matching
    /// the internal <c>System.DirectoryServices.ActiveDirectory.SystemFlag</c> enum.
    /// </summary>
    [Flags]
    public enum CrossRefSystemFlags
    {
        /// <summary>The naming context is in NTDS (an Active Directory naming context).</summary>
        NtdsNC = 0x1,
        /// <summary>The naming context is a domain.</summary>
        NtdsDomain = 0x2
    }
}
