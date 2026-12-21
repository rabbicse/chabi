using System.Text.RegularExpressions;
using ChabiFullstack.Chabi;

namespace ChabiFullstack;

/// <summary>
/// The browser API, <c>/bff/*</c> (CONTRACT.md §5). The browser never sees a client secret,
/// an access, refresh or MFA token: they live in the sealed httpOnly cookies and in calls to
/// Chabi. Request bodies are never logged.
/// </summary>
public sealed partial class Bff(
    Config cfg, IChabiClient chabi, SessionCookies cookies, Refresher refresher, NoteStore notes,
    TimeProvider clock, ILogger<Bff> log)
{
    public static void Map(IEndpointRouteBuilder app)
    {
        app.MapGet("/bff/info", (Bff b) => b.Info());
        app.MapPost("/bff/signup", (HttpContext c, Bff b) => b.SignUp(c));
        app.MapPost("/bff/signin", (HttpContext c, Bff b) => b.SignIn(c));
        app.MapPost("/bff/signin/mfa", (HttpContext c, Bff b) => b.SignInMfa(c));
        app.MapPost("/bff/signout", (HttpContext c, Bff b) => b.SignOut(c));
        app.MapGet("/bff/me", (HttpContext c, Bff b) => b.Me(c));
        app.MapGet("/bff/me/live", (HttpContext c, Bff b) => b.MeLive(c));
        app.MapGet("/bff/sessions", (HttpContext c, Bff b) => b.Sessions(c));
        app.MapDelete("/bff/sessions/{id}", (HttpContext c, string id, Bff b) => b.RevokeSession(c, id));
        app.MapGet("/bff/mfa", (HttpContext c, Bff b) => b.Mfa(c));
        app.MapPost("/bff/mfa/totp", (HttpContext c, Bff b) => b.BeginTotp(c));
        app.MapPost("/bff/mfa/totp/confirm", (HttpContext c, Bff b) => b.ConfirmTotp(c));
        app.MapGet("/bff/notes", (HttpContext c, Bff b) => b.ListNotes(c));
        app.MapPost("/bff/notes", (HttpContext c, Bff b) => b.AddNote(c));
        app.MapDelete("/bff/notes/{id}", (HttpContext c, string id, Bff b) => b.DeleteNote(c, id));
        app.MapGet("/bff/reports", (HttpContext c, Bff b) => b.Report(c));
    }

    private Task<IResult> ListNotes(HttpContext c) => WithSession(c, v => Task.FromResult(notes.List(v)));
    private Task<IResult> AddNote(HttpContext c) => WithSession(c, v => notes.AddAsync(v, c.Request));
    private Task<IResult> DeleteNote(HttpContext c, string id) => WithSession(c, v => Task.FromResult(notes.Delete(v, id)));
    private Task<IResult> Report(HttpContext c) => WithSession(c, v => Task.FromResult(notes.Report(v)));

    private static readonly IResult SignedIn = Results.Json(new { status = "signed_in" });

    [GeneratedRegex(@"\A[A-Za-z0-9-]{1,64}\z")]
    private static partial Regex SessionIdPattern();

    private long Now => clock.GetUtcNow().ToUnixTimeSeconds();
    private ClientMeta Meta(HttpContext ctx) => ClientMetaReader.From(ctx, cfg.TrustProxyHeaders);

    private IResult Info() => Results.Json(new { stack = Config.StackId, backend = Config.BackendName, transport = cfg.Transport });

    private async Task<IResult> SignUp(HttpContext ctx)
    {
        var (body, error) = await JsonBody.ReadAsync(ctx.Request);
        if (body is null)
        {
            return error!;
        }
        if (!body.TryString("name", out var name, out error) || !body.TryString("email", out var email, out error)
            || !body.TryString("password", out var password, out error))
        {
            return error!;
        }
        var meta = Meta(ctx);
        try
        {
            await chabi.RegisterAsync(new RegisterRequest(email, password, name), meta, ctx.RequestAborted);
            Tokens tokens;
            try
            {
                tokens = await chabi.LoginAsync(email, password, meta, ctx.RequestAborted);
            }
            catch (ChabiError e) when (e.Code is "invalid_credentials" or "email_not_verified" or "mfa_required" or "account_locked")
            {
                // Registered, but Chabi hides whether the address already had an account.
                return Results.Json(new { status = "check_email" }, statusCode: 202);
            }
            StartSession(ctx, tokens);
            return Results.Json(new { status = "signed_in" }, statusCode: 201);
        }
        catch (ChabiError e)
        {
            return Errors.FromChabi(ctx.Response, e);
        }
    }

    private async Task<IResult> SignIn(HttpContext ctx)
    {
        var (body, error) = await JsonBody.ReadAsync(ctx.Request);
        if (body is null)
        {
            return error!;
        }
        if (!body.TryString("email", out var email, out error) || !body.TryString("password", out var password, out error))
        {
            return error!;
        }
        try
        {
            StartSession(ctx, await chabi.LoginAsync(email, password, Meta(ctx), ctx.RequestAborted));
            return SignedIn;
        }
        catch (ChabiError e) when (e.Code == "mfa_required")
        {
            // The MFA token goes into its own sealed cookie, never into the body.
            if (!e.Details.TryGetValue("mfa_token", out var mfaToken) || mfaToken.Length == 0)
            {
                return Errors.Write(502, ChabiError.Upstream, "the sign-in service asked for a second factor without a token");
            }
            long lifetime = 300;
            if (e.Details.TryGetValue("expires_in", out var s))
            {
                lifetime = long.TryParse(s, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var seconds) ? Math.Min(300, seconds) : 0;
            }
            if (lifetime <= 0)
            {
                return Errors.Write(502, ChabiError.Upstream, "the sign-in service gave a second-factor token that is already expired");
            }
            cookies.SetMfa(ctx.Response, new MfaPayload(mfaToken, Now + lifetime));
            return Results.Json(new { status = "mfa_required" });
        }
        catch (ChabiError e)
        {
            return Errors.FromChabi(ctx.Response, e);
        }
    }

    private async Task<IResult> SignInMfa(HttpContext ctx)
    {
        var (state, mfa) = cookies.ReadMfa(ctx.Request);
        if (state != CookieState.Valid)
        {
            cookies.ClearMfa(ctx.Response);
            return Errors.Write(401, "invalid_mfa_token", "the sign-in took too long; sign in again");
        }
        var (body, error) = await JsonBody.ReadAsync(ctx.Request);
        if (body is null)
        {
            return error!;
        }
        if (!body.TryString("code", out var code, out error))
        {
            return error!;
        }
        try
        {
            StartSession(ctx, await chabi.LoginMfaAsync(mfa!.MfaToken, code, Meta(ctx), ctx.RequestAborted));
            return SignedIn;
        }
        catch (ChabiError e)
        {
            // A wrong code may be retried with the same MFA cookie; a dead MFA token may not.
            if (e.Code is "invalid_mfa_token" or "account_locked")
            {
                cookies.ClearMfa(ctx.Response);
            }
            return Errors.FromChabi(ctx.Response, e);
        }
    }

    private async Task<IResult> SignOut(HttpContext ctx)
    {
        var (state, session) = cookies.ReadSession(ctx.Request);
        if (state == CookieState.Valid)
        {
            try
            {
                // Not the request's token: a browser that goes away still gets its tokens revoked.
                // Bounded by Chabi's call timeout, for the wait on an in-flight refresh too.
                using var bounded = new CancellationTokenSource(RestChabiClient.Timeout);
                var newest = await refresher.NewestAsync(session!.RefreshToken, bounded.Token);
                await chabi.LogoutAsync(newest, Meta(ctx), bounded.Token);
            }
            catch (ChabiError e)
            {
                log.LogWarning("Logout at Chabi failed with {Code}; the cookies are cleared anyway", e.Code);
            }
            catch (Exception e)
            {
                // Timeouts and anything unexpected: sign-out still answers 204. No message, it could carry tokens.
                log.LogWarning("Logout at Chabi failed ({Type}); the cookies are cleared anyway", e.GetType().Name);
            }
            finally
            {
                refresher.Forget(session!.SessionId);
            }
        }
        cookies.ClearSession(ctx.Response);
        cookies.ClearMfa(ctx.Response);
        return Results.NoContent();
    }

    private Task<IResult> Me(HttpContext ctx) => WithSession(ctx, async (v, s) =>
    {
        var p = await chabi.MeAsync(s.AccessToken, Meta(ctx), ctx.RequestAborted);
        return Results.Json(new { sub = p.Sub, email = p.Email, name = p.Name, roles = p.Roles, permissions = p.Permissions, session_id = s.SessionId });
    });

    private Task<IResult> MeLive(HttpContext ctx) => WithSession(ctx, async (v, s) =>
    {
        var i = await chabi.IntrospectAsync(s.AccessToken, Meta(ctx), ctx.RequestAborted);
        if (!i.Active)
        {
            cookies.ClearSession(ctx.Response);
            return Errors.Write(401, "invalid_token", "the session is no longer active");
        }
        return Results.Json(new { active = true, sub = i.Sub, email = i.Email, roles = i.Roles, permissions = i.Permissions, session_id = i.SessionId });
    });

    private Task<IResult> Sessions(HttpContext ctx) => WithSession(ctx, async (v, s) =>
    {
        var list = await chabi.SessionsAsync(s.AccessToken, Meta(ctx), ctx.RequestAborted);
        return Results.Json(new
        {
            items = list.Select(x => new { id = x.Id, ip = x.Ip, user_agent = x.UserAgent, created_at = x.CreatedAt, current = x.Id == s.SessionId }),
        });
    });

    private async Task<IResult> RevokeSession(HttpContext ctx, string id)
    {
        if (!SessionIdPattern().IsMatch(id))
        {
            return Errors.Write(404, "not_found", "no such session");
        }
        return await WithSession(ctx, async (v, s) =>
        {
            await chabi.RevokeSessionAsync(s.AccessToken, id, Meta(ctx), ctx.RequestAborted);
            if (id == s.SessionId)
            {
                cookies.ClearSession(ctx.Response);
                refresher.Forget(s.SessionId);
            }
            return Results.NoContent();
        });
    }

    private Task<IResult> Mfa(HttpContext ctx) => WithSession(ctx, async (v, s) =>
    {
        var m = await chabi.MfaAsync(s.AccessToken, Meta(ctx), ctx.RequestAborted);
        return Results.Json(new { enabled = m.Enabled, recovery_codes_left = m.RecoveryCodesLeft });
    });

    private Task<IResult> BeginTotp(HttpContext ctx) => WithSession(ctx, async (v, s) =>
    {
        var (body, error) = await JsonBody.ReadAsync(ctx.Request);
        if (body is null)
        {
            return error!;
        }
        if (!body.TryString("password", out var password, out error))
        {
            return error!;
        }
        // The one answer that shows the user their authenticator secret, once.
        var t = await chabi.BeginTotpAsync(s.AccessToken, password, Meta(ctx), ctx.RequestAborted);
        return Results.Json(new { secret = t.Secret, otpauth_uri = t.OtpauthUri });
    });

    private Task<IResult> ConfirmTotp(HttpContext ctx) => WithSession(ctx, async (v, s) =>
    {
        var (body, error) = await JsonBody.ReadAsync(ctx.Request);
        if (body is null)
        {
            return error!;
        }
        if (!body.TryString("code", out var code, out error))
        {
            return error!;
        }
        var codes = await chabi.ConfirmTotpAsync(s.AccessToken, code, Meta(ctx), ctx.RequestAborted);
        return Results.Json(new { recovery_codes = codes });
    });

    private void StartSession(HttpContext ctx, Tokens t)
    {
        if (string.IsNullOrEmpty(t.SessionId))
        {
            throw ChabiError.BadAnswer("Chabi returned tokens without a session id");
        }
        cookies.SetSession(ctx.Response, new SessionPayload(t.AccessToken, t.RefreshToken, Now + t.ExpiresIn, t.SessionId), t.RefreshExpiresIn);
        if (cookies.ReadMfa(ctx.Request).State != CookieState.Absent)
        {
            cookies.ClearMfa(ctx.Response);
        }
    }

    private Task<IResult> WithSession(HttpContext ctx, Func<Viewer, Task<IResult>> handle) =>
        WithSession(ctx, (v, _) => handle(v));

    /// <summary>
    /// A "session" endpoint: the cookie must open (else 401 missing_session), the merged
    /// refresh runs when the access token is about to expire (§4.2), and the access token is
    /// verified (§4.3). A user call that Chabi answers invalid_token or unauthenticated clears
    /// the cookie.
    /// </summary>
    private async Task<IResult> WithSession(HttpContext ctx, Func<Viewer, SessionPayload, Task<IResult>> handle)
    {
        var (state, session) = cookies.ReadSession(ctx.Request);
        if (state != CookieState.Valid)
        {
            if (state == CookieState.Invalid)
            {
                cookies.ClearSession(ctx.Response);
            }
            return Errors.Write(401, "missing_session", "sign in first");
        }

        var s = session!;
        Refreshed? refreshed = null;
        if (s.ExpiresAt - Now < cfg.RefreshLeewaySeconds)
        {
            try
            {
                refreshed = await refresher.RefreshAsync(chabi, s.RefreshToken, s.SessionId, Meta(ctx));
                var t = refreshed.Tokens;
                s = new SessionPayload(t.AccessToken, t.RefreshToken, refreshed.ExpiresAt, t.SessionId.Length > 0 ? t.SessionId : s.SessionId);
            }
            catch (ChabiError e) when (e.RefusesRefresh)
            {
                cookies.ClearSession(ctx.Response);
                return Errors.FromChabi(ctx.Response, e);
            }
            catch (ChabiError e)
            {
                // Not now: carry on with the old access token while it lasts.
                if (Now >= s.ExpiresAt)
                {
                    return Errors.FromChabi(ctx.Response, e);
                }
            }
        }

        var (viewer, code) = await AccessTokens.VerifyAsync(ctx, AccessTokens.CookieScheme, s.AccessToken);
        if (viewer is null)
        {
            if (code == ChabiError.Unavailable)
            {
                return Errors.Write(503, code, "the sign-in service's keys are unavailable");
            }
            cookies.ClearSession(ctx.Response);
            return Errors.Write(401, code!, code == "token_expired" ? "the session has expired" : "the session is not valid");
        }
        if (refreshed is not null)
        {
            cookies.SetSession(ctx.Response, s, refreshed.Tokens.RefreshExpiresIn);
        }

        try
        {
            return await handle(viewer, s);
        }
        catch (ChabiError e)
        {
            if (e.Code is "invalid_token" or "unauthenticated")
            {
                cookies.ClearSession(ctx.Response);
            }
            return Errors.FromChabi(ctx.Response, e);
        }
    }
}
