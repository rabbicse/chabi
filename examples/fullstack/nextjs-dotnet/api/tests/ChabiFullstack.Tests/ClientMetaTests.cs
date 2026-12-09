using System.Net;
using Microsoft.AspNetCore.Http;

namespace ChabiFullstack.Tests;

/// <summary>CONTRACT.md §4.4: who the browser is, as told to Chabi.</summary>
public class ClientMetaTests
{
    private static HttpContext Context(string peer, params string[] forwarded)
    {
        var ctx = new DefaultHttpContext();
        ctx.Connection.RemoteIpAddress = IPAddress.Parse(peer);
        if (forwarded.Length > 0)
        {
            ctx.Request.Headers["X-Forwarded-For"] = forwarded;
        }
        ctx.Request.Headers.UserAgent = "Browser/1.0";
        return ctx;
    }

    [Fact]
    public void ProxyHeadersAreIgnoredByDefault()
    {
        var meta = ClientMetaReader.From(Context("10.1.2.3", "198.51.100.1"), trustProxyHeaders: false);
        Assert.Equal("10.1.2.3", meta.ForwardedFor);
        Assert.Equal("Browser/1.0", meta.UserAgent);
    }

    [Fact]
    public void TrustedProxyHeaderGivesTheRightMostEntryOfTheLastLine()
    {
        var meta = ClientMetaReader.From(Context("10.1.2.3", "1.1.1.1, 2.2.2.2", "3.3.3.3,  198.51.100.9 "), trustProxyHeaders: true);
        Assert.Equal("198.51.100.9", meta.ForwardedFor);
    }

    [Theory]
    [InlineData("not-an-ip")]
    [InlineData("1.1.1.1, ")]
    [InlineData("1.1.1.1, evil")]
    public void UnparsableEntryFallsBackToThePeer(string header)
    {
        Assert.Equal("10.1.2.3", ClientMetaReader.From(Context("10.1.2.3", header), trustProxyHeaders: true).ForwardedFor);
    }

    [Fact]
    public void MappedIpv4PeerIsShownAsIpv4()
    {
        Assert.Equal("10.1.2.3", ClientMetaReader.From(Context("::ffff:10.1.2.3"), trustProxyHeaders: false).ForwardedFor);
        Assert.Equal("2001:db8::1", ClientMetaReader.From(Context("2001:db8::1"), trustProxyHeaders: false).ForwardedFor);
    }

    [Fact]
    public void UserAgentIsCutTo512Bytes()
    {
        var ctx = Context("10.1.2.3");
        ctx.Request.Headers.UserAgent = new string('a', 511) + "é" + "zzz";
        var ua = ClientMetaReader.From(ctx, false).UserAgent;
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(ua) <= 512);
        Assert.StartsWith(new string('a', 511), ua);
    }

    [Fact]
    public async Task BffForwardsThePeerNotTheBrowsersHeaderByDefault()
    {
        using var app = new AppFactory();
        var request = Http.Request(HttpMethod.Post, "/bff/signin", new { email = "a@example.com", password = "x" });
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", "198.51.100.66");
        request.Headers.TryAddWithoutValidation("User-Agent", "Browser/2.0");
        await app.Client().SendAsync(request);
        var meta = Assert.Single(app.Chabi.Metas);
        Assert.NotEqual("198.51.100.66", meta.ForwardedFor);
        Assert.Equal("Browser/2.0", meta.UserAgent);
    }

    [Fact]
    public async Task BffForwardsTheHeaderWhenTrusted()
    {
        using var app = new AppFactory(s => s["TRUST_PROXY_HEADERS"] = "true");
        var request = Http.Request(HttpMethod.Post, "/bff/signin", new { email = "a@example.com", password = "x" });
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", "198.51.100.66");
        await app.Client().SendAsync(request);
        Assert.Equal("198.51.100.66", Assert.Single(app.Chabi.Metas).ForwardedFor);
    }
}
