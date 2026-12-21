using System.Collections.Generic;
using System.DirectoryServices.Protocols;
using System.Linq;
using System.Threading.Tasks;
using CommonLibTest.Facades;
using SharpHoundCommonLib;
using SharpHoundCommonLib.Enums;
using SharpHoundCommonLib.LDAPQueries;
using Xunit;

namespace CommonLibTest;

public class LdapForestDomainsTests {
    [Fact]
    public void ForestDomainCrossRefs_MatchesDotNetForestDomainsFilter() {
        // System.DirectoryServices.ActiveDirectory.Forest.GetDomains requires both the NtdsNC (1)
        // and NtdsDomain (2) bits using the bitwise OR matching rule, one clause per bit.
        Assert.Equal(
            "(&(objectCategory=crossRef)" +
            "(systemflags:1.2.840.113556.1.4.804:=1)" +
            "(systemflags:1.2.840.113556.1.4.804:=2))",
            CommonFilters.ForestDomainCrossRefs);
    }

    [Fact]
    public void CrossRefSystemFlags_MatchDocumentedValues() {
        Assert.Equal(0x1, (int)CrossRefSystemFlags.NtdsNC);
        Assert.Equal(0x2, (int)CrossRefSystemFlags.NtdsDomain);
    }

    [Fact]
    public void CreateForestDomainsQuery_SearchesPartitionsContainerOneLevel() {
        var query = LdapUtils.CreateForestDomainsQuery("child.example.test");

        Assert.Equal("child.example.test", query.DomainName);
        Assert.Equal(NamingContext.Configuration, query.NamingContext);
        Assert.Equal("CN=Partitions", query.RelativeSearchBase);
        Assert.Null(query.SearchBase);
        Assert.Equal(SearchScope.OneLevel, query.SearchScope);
        Assert.Equal(CommonFilters.ForestDomainCrossRefs, query.LDAPFilter);
        Assert.Equal(new[] { LDAPProperties.DnsRoot }, query.Attributes);
        Assert.False(query.GlobalCatalog);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task GetForestDomains_RequiresDomainName(string domain) {
        using var utils = new LdapUtils();

        var result = Assert.Single(await utils.GetForestDomains(domain).ToListAsync());

        Assert.False(result.IsSuccess);
        Assert.Contains("domain name is required", result.Error);
    }

    [Fact]
    public async Task ReadForestDomains_ReturnsDnsRootOfEachCrossRef() {
        var results = await LdapUtils.ReadForestDomains(new[] {
            Ok(CrossRef("example.test")),
            Ok(CrossRef("child.example.test")),
            Ok(CrossRef("alternate.test"))
        }.ToAsyncEnumerable(), null).ToListAsync();

        Assert.All(results, r => Assert.True(r.IsSuccess));
        Assert.Equal(new[] { "example.test", "child.example.test", "alternate.test" },
            results.Select(r => r.Value));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task ReadForestDomains_SkipsCrossRefsWithoutDnsRoot(string dnsRoot) {
        var results = await LdapUtils.ReadForestDomains(new[] {
            Ok(CrossRef(dnsRoot)),
            Ok(CrossRef("example.test"))
        }.ToAsyncEnumerable(), null).ToListAsync();

        var result = Assert.Single(results);
        Assert.True(result.IsSuccess);
        Assert.Equal("example.test", result.Value);
    }

    [Fact]
    public async Task ReadForestDomains_QueryFailureYieldsSingleFailureAndStops() {
        var query = LdapUtils.CreateForestDomainsQuery("example.test");
        var results = await LdapUtils.ReadForestDomains(new[] {
            Ok(CrossRef("example.test")),
            LdapResult<IDirectoryObject>.Fail("server down", query),
            Ok(CrossRef("child.example.test"))
        }.ToAsyncEnumerable(), null).ToListAsync();

        Assert.Equal(2, results.Count);
        Assert.True(results[0].IsSuccess);
        Assert.Equal("example.test", results[0].Value);
        Assert.False(results[1].IsSuccess);
        Assert.Equal("server down", results[1].Error);
    }

    [Fact]
    public async Task ReadForestDomains_FailureWithoutMessageStillReportsError() {
        var results = await LdapUtils.ReadForestDomains(new[] {
            LdapResult<IDirectoryObject>.Fail()
        }.ToAsyncEnumerable(), null).ToListAsync();

        var result = Assert.Single(results);
        Assert.False(result.IsSuccess);
        Assert.False(string.IsNullOrWhiteSpace(result.Error));
    }

    private static LdapResult<IDirectoryObject> Ok(IDirectoryObject entry) => LdapResult<IDirectoryObject>.Ok(entry);

    private static IDirectoryObject CrossRef(string dnsRoot) {
        var properties = new Dictionary<string, object>();
        if (dnsRoot != null) properties.Add(LDAPProperties.DnsRoot, dnsRoot);
        return new MockDirectoryObject("CN=crossRef,CN=Partitions,CN=Configuration,DC=example,DC=test", properties);
    }
}
