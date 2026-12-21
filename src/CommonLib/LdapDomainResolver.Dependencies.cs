using System;
using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using Microsoft.Extensions.Logging;
using SharpHoundCommonLib.Enums;
using SharpHoundRPC.NetAPINative;

namespace SharpHoundCommonLib {
    // Internal dependency contracts and injection for tests without AD access.
    // Concrete LDAP and framework adapters stay beside their resolution logic.
    internal sealed partial class LdapDomainResolver {
        // Creates an unbound connection owned and disposed by the resolver.
        internal delegate IConnection ConnectionFactory(string target, bool ssl, bool pinServer);

        // Reads the USERDNSDOMAIN endpoint hint when no explicit target or UserDomain hint is available.
        internal delegate string EnvironmentDomainReader();

        // Reads the local computer's domain membership, the last endpoint hint. It must not contact a
        // domain controller: it only supplies a name, and the controlled connection reads the identity.
        internal delegate string MachineDomainReader();

        // Injection seam for tests. The machine domain hint is off unless a reader is supplied, so tests
        // never depend on the domain membership of the machine running them.
        internal LdapDomainResolver(LdapConfig config,
            ConnectionFactory createConnection, EnvironmentDomainReader getEnvironmentDomain,
            ILogger log = null, Func<string, ILegacyDomain> getLegacyDomain = null,
            MachineDomainReader getMachineDomain = null) {
            _config = config;
            _createConnection = createConnection;
            _getEnvironmentDomain = getEnvironmentDomain;
            _log = log ?? Logging.LogProvider.CreateLogger("LdapDomainResolver");
            _getLegacyDomain = getLegacyDomain ?? OpenLegacyDomain;
            _getMachineDomain = getMachineDomain ?? (() => null);
        }

        // Reads the local computer's domain from its LSA (DsRoleGetPrimaryDomainInformation with no
        // server), which is a local query. Any failure only means there is no hint.
        private string ReadMachineDomain() {
            try {
                var result = NetAPIMethods.DsRoleGetPrimaryDomainInformation(null);
                if (result.IsFailed) {
                    _log.LogDebug("Unable to read the local computer's domain membership: {Status} {Error}",
                        result.Status, result.Error);
                    return null;
                }

                return SelectMachineDomain(result.Value);
            }
            catch (Exception e) {
                _log.LogDebug(e, "Unable to read the local computer's domain membership");
                return null;
            }
        }

        // Standalone machines report a workgroup name in the flat name field, which is not a domain.
        internal static string SelectMachineDomain(NetAPIStructs.DsRolePrimaryDomainInfoBasic info) {
            switch (info.MachineRole) {
                case NetAPIStructs.DsRoleMachineRole.StandaloneWorkstation:
                case NetAPIStructs.DsRoleMachineRole.StandaloneServer:
                    return null;
                default:
                    return Normalize(info.DomainNameDns) ?? Normalize(info.DomainNameFlat);
            }
        }

        // Limited to direct resolver operations and connection ownership.
        internal interface IConnection : IDisposable {
            void Bind();
            IReadOnlyList<IDirectoryObject> Search(SearchRequest request);
            // A null cookie means the response omitted the paging control; empty means complete.
            IReadOnlyList<IDirectoryObject> SearchPage(SearchRequest request, out byte[] cookie);
        }

        // Owned by the resolver; only plain values leave the private framework adapter.
        internal interface ILegacyDomain : IDisposable {
            string Name { get; }
            string DefaultNamingContext { get; }
            string ForestName { get; }
            string DomainSid { get; }
            string PdcRoleOwnerName { get; }
            string ReadNamingContext(string attribute);
            IReadOnlyList<string> ReadControllerNames();
            IReadOnlyDictionary<string, TrustType> ReadTrustTypes();
        }
    }
}
