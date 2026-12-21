# SharpHoundCommon

SharpHoundCommon provides the high-level shared components used to build AD enumeration workflows. It includes initialization, caching, LDAP helpers, host and service processors, and registry and user-rights collection logic used by SharpHound collectors.

## When to use this package

Use `SharpHoundCommon` if you are building a collector or integration that needs higher-level enumeration behavior. This is the package most consumers should start with.

## Requirements

- .NET Framework 4.7.2
- Windows and Active Directory oriented workloads

## Install

```powershell
dotnet add package SharpHoundCommon
```

## Getting started

```csharp
using SharpHoundCommonLib;

CommonLib.InitializeCommonLib();
```

You may optionally provide an `ILogger` and a pre-created `Cache` instance to `CommonLib.InitializeCommonLib(...)`.

## Included capabilities

- Shared initialization and cache management via `CommonLib` and `Cache`
- LDAP querying and identity resolution via `LdapUtils`
- Host availability, SMB, and LDAP service checks via `ComputerAvailability`, `SmbProcessor`, and `DCLdapProcessor`
- Registry collection orchestration via `RegistryProcessor`
- User rights, SPN, and certificate-related processing helpers

## Domain resolution metadata

`SharpHoundCommonLib.Models.LdapDomainInfo` holds plain domain metadata: domain and forest names, the domain SID, naming contexts, the PDC hostname, `DomainControllerNames`, and `TrustTypes`. Additional strings may be null; collections start empty. `TrustTypes` compares target domain names case-insensitively.

Controlled LDAP discovery includes both writable and read-only domain controllers in `DomainControllerNames`, providing candidates for the connection pool's controller fallback strategy.

Trust classification shares the same LDAP type and attribute rules between domain resolution and trust processing. Within-forest trusts require cross-reference topology to distinguish parent-child, tree-root, and shortcut relationships; unavailable topology produces `Unknown`. Missing or unsupported LDAP trust types also produce `Unknown` when no resolved classification is available. The trust processor uses `trustPartner` for the target domain name and classification lookup, falling back to `cn` when `trustPartner` is unavailable. The public attributes-only `DomainTrustProcessor.TrustAttributesToType` helper has been removed; classification is internal and uses LDAP trust types alongside attributes and available topology.

All `GetDomain` overloads now return `LdapDomainInfo` through the synchronous `bool`/`out` pattern instead of framework `Domain` objects. Success requires a resolved name and default naming context. Callers should use the returned naming contexts and check optional metadata before using it. Successful results from controlled LDAP and opted-in framework fallback are equally valid and cached per `LdapUtils` instance, case-insensitively. A failed resolution is remembered for 30 seconds, during which instance calls for that name return `false` without reconnecting. `SetLdapConfig` and `ResetUtils` clear both. Static calls are not cached. `GetDomain` returns `false`, rather than throwing, for any resolution failure.

Failed metadata reads are retried by subsequent instance `GetDomain` calls after a 30-second backoff. Successful reads, including empty results or an `Unknown` trust classification, remain cached. Topology recovery recomputes classifications from the cached trust records. Refresh uses the resolution path that supplied the cached identity and verifies that identity; controlled refresh stays on the original endpoint and does not invoke framework fallback. Framework results also retry failed forest and naming-context reads. Failures preserve the previous metadata. Refresh publishes a new `LdapDomainInfo` snapshot, so callers must call `GetDomain` again to receive recovered metadata. Previously returned snapshots remain unchanged by refresh.

`LdapConfig.AllowUncontrolledDomainFallback` defaults to `false` and appears in configuration logging. `GetDomain` attempts controlled LDAP first and permits legacy framework resolution only after core identity resolution fails and this flag is enabled. Authentication rejection (`InvalidCredentials` or `InappropriateAuthentication`) on either controlled transport stops resolution without legacy fallback, regardless of `ForceSSL`. Fallback use is logged and may ignore LDAP settings. Successful controlled results with unavailable additional metadata never trigger legacy enrichment.

`LdapConfig.UserDomain` declares the DNS or NetBIOS domain associated with the user's credentials. The internal controlled resolver selects its endpoint in this order: `Server`, the supplied domain argument, `UserDomain`, `USERDNSDOMAIN`, then the domain the local computer is joined to. Null, empty, or whitespace hints are ignored. `USERDNSDOMAIN` is only set for interactive logons, so services, SYSTEM, and local accounts rely on the computer's domain, which is read locally from the LSA (`DsRoleGetPrimaryDomainInformation`) without contacting a domain controller. Standalone computers provide no hint. Every hint is only a name: the connection uses the configured LDAP settings. The resolved identity comes from LDAP; the hint does not restrict collection to the credential domain.

For reliable `/netonly` use, supply an explicit `Server` or domain argument to `GetDomain` and leave `Username` unset so LDAP binding can use ambient outbound credentials. For example, run the calling application under `runas /netonly` and resolve the target through the static overload:

```csharp
var config = new LdapConfig {
    Server = "dc.child.example.test",
    ForceSSL = true
};

if (LdapUtils.GetDomain("child.example.test", config, out var domain)) {
    // domain.Name and domain.DefaultNamingContext come from the target's LDAP response.
    var searchBase = domain.DefaultNamingContext;
}
```

`UserDomain` defaults to null and appears in configuration logging. It guides endpoint selection without changing credentials or the Windows authentication context. For reliable `/netonly` targeting, supply `Server` or a domain argument to `GetDomain`; `USERDNSDOMAIN` and the computer's domain are only last-resort target hints.

Controlled resolution tries SSL first, using `SSLPort` (default 636). An SSL operation failure permits a retry on the same endpoint using `Port` (default 389) only when `ForceSSL` is false. Invalid credentials or inappropriate authentication fail resolution without a transport retry. It preserves `AuthType`, enables signing and sealing on plaintext connections unless `DisableSigning` is set, and validates certificates unless `DisableCertVerification` is set. A configured `Username` supplies explicit credentials instead of ambient credentials.

With `Server` configured, every resolver read stays on that host with referrals and automatic reconnection disabled. Discovered PDC and controller names are returned as metadata. A supplied DNS domain or NetBIOS alias must match the target's advertised identity; a mismatch fails controlled resolution. DNS matches, including single-label names, are accepted before requiring a NetBIOS cross-reference. Unavailable SID, PDC, controller, or trust metadata preserves successful core resolution without changing endpoints or invoking legacy enrichment.

## Forest domain enumeration

`ILdapUtils.GetForestDomains(domain)` enumerates the DNS names of every domain in the forest that contains `domain`, through the configured LDAP connection pool. It replaces `System.DirectoryServices.ActiveDirectory.Forest.Domains` for callers that previously reached the forest through a framework `Domain` object. It performs the same search that `Forest.Domains` does: a one-level search of `CN=Partitions` in the configuration naming context for `crossRef` objects with both the `CrossRefSystemFlags.NtdsNC` and `CrossRefSystemFlags.NtdsDomain` `systemFlags` bits set (`CommonFilters.ForestDomainCrossRefs`), reading `dnsRoot`. Entries without a `dnsRoot` are skipped. A query failure yields a single failed result and ends enumeration. Domain SIDs are not included; resolve them with `GetDomainSidFromDomainName`. A domain name is required: a null or blank `domain` yields a single failed result.

## Relationship to SharpHoundRPC

`SharpHoundCommon` depends on `SharpHoundRPC` and is intended to be the higher-level entry point. Most consumers should not reference `SharpHoundRPC` directly unless they need its lower-level SAM, LSA, NetAPI, or registry APIs.

## Source and support

- Source: https://github.com/SpecterOps/SharpHoundCommon
- Issues: https://github.com/SpecterOps/SharpHoundCommon/issues
- License: GPL-3.0-only
