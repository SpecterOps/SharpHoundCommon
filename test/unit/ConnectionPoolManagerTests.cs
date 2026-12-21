using System;
using SharpHoundCommonLib;
using Xunit;

namespace CommonLibTest;

public class ConnectionPoolManagerTests {
    private const string DomainName = "child.example.test";
    private const string DomainSid = "S-1-5-21-1-2-3";

    [Fact]
    public void ResolveIdentifier_RemembersFailedLookupUntilBackoffExpires() {
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var lookups = 0;
        var succeed = false;
        using var manager = new ConnectionPoolManager(new LdapConfig(), null, null, () => now, _ => {
            lookups++;
            return succeed ? (true, DomainSid) : (false, null);
        });

        Assert.Equal(DomainName, manager.ResolveIdentifier(DomainName));
        succeed = true;
        // The backoff applies case-insensitively and keeps the identifier as the pool key.
        now = now.AddSeconds(29);
        Assert.Equal("CHILD.EXAMPLE.TEST", manager.ResolveIdentifier("CHILD.EXAMPLE.TEST"));
        Assert.Equal(1, lookups);

        now = now.AddSeconds(1);
        Assert.Equal(DomainSid, manager.ResolveIdentifier(DomainName));
        Assert.Equal(2, lookups);
    }

    [Fact]
    public void ResolveIdentifier_CachesSuccessfulLookup() {
        var lookups = 0;
        using var manager = new ConnectionPoolManager(new LdapConfig(), null, null, null, _ => {
            lookups++;
            return (true, DomainSid);
        });

        Assert.Equal(DomainSid, manager.ResolveIdentifier(DomainName));
        Assert.Equal(DomainSid, manager.ResolveIdentifier(DomainName));
        Assert.Equal(1, lookups);
    }
}
