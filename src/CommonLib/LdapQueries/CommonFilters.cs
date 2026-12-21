using SharpHoundCommonLib.Enums;

namespace SharpHoundCommonLib.LDAPQueries
{
    public static class CommonFilters
    {
        public static string EnabledOnly => "(!(UserAccountControl:1.2.840.113556.1.4.803:=2))";

        public static string NeedsGPCFilePath => "(gpcfilesyspath=*)";

        public static string NeedsSPN => "(serviceprincipalname=*)";

        public static string ExcludeDomainControllers => "(!(userAccountControl:1.2.840.113556.1.4.803:=8192))";

        public static string DomainControllers => "(userAccountControl:1.2.840.113556.1.4.803:=8192)";

        public static string TrustedDomains => "(objectclass=trusteddomain)";

        /// <summary>
        /// Matches the crossRef objects for the domains of a forest when searched one level under
        /// <c>CN=Partitions,&lt;configuration naming context&gt;</c>: crossRefs with both the NtdsNC and
        /// NtdsDomain systemFlags bits set. This is the same filter .NET's
        /// <c>System.DirectoryServices.ActiveDirectory.Forest.Domains</c> uses.
        /// </summary>
        public static string ForestDomainCrossRefs =>
            "(&(objectCategory=crossRef)" +
            $"({LDAPProperties.SystemFlags}:1.2.840.113556.1.4.804:={(int)CrossRefSystemFlags.NtdsNC})" +
            $"({LDAPProperties.SystemFlags}:1.2.840.113556.1.4.804:={(int)CrossRefSystemFlags.NtdsDomain}))";

        public static string SpecificSID(string sid)
        {
            var hSid = Helpers.ConvertSidToHexSid(sid);
            return $"(objectsid={hSid})";
        }

        public static string SpecificGUID(string guid)
        {
            var hGuid = Helpers.ConvertGuidToHexGuid(guid);
            return $"(objectguid={hGuid})";
        }
    }
}