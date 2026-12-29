package com.example.chabi.fullstack;

import com.example.chabi.fullstack.chabi.ChabiError;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * The cross-site request check (CONTRACT.md section 4.1). For every request under /bff/ that is
 * not GET or HEAD, before routing, reading the body or opening a cookie: Origin must equal
 * APP_ORIGIN byte for byte, and the media type must be application/json. Otherwise 403
 * forbidden_origin with no cookie change. /api has no such check: it ignores cookies.
 */
public class CsrfFilter extends OncePerRequestFilter {

    private final String origin;

    public CsrfFilter(Config cfg) {
        this.origin = cfg.appOrigin();
    }

    static boolean json(String contentType) {
        if (contentType == null) {
            return false;
        }
        int semi = contentType.indexOf(';');
        String media = (semi < 0 ? contentType : contentType.substring(0, semi)).strip();
        return media.toLowerCase(Locale.ROOT).equals("application/json");
    }

    /** Exactly one Origin header (however many lines or values it came as), equal to APP_ORIGIN. */
    private boolean exactlyOneOrigin(HttpServletRequest req) {
        List<String> all = Collections.list(req.getHeaders("Origin"));
        return all.size() == 1 && origin.equals(all.get(0));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        // A path that is not in canonical form is refused before anything else: only the exact
        // spelling /bff/... or /api/... reaches a handler, so no spelling can dodge the check below.
        String raw = Web.rawPath(req);
        String canon = Web.normalize(raw);
        if (canon == null || (!raw.equals(canon) && (Web.guarded(canon) || Web.guarded(raw)))) {
            var r = Web.error(req, new ChabiError(404, "not_found", "not found"));
            res.setStatus(404);
            res.setContentType("application/json");
            res.getOutputStream().write(r.getBody());
            return;
        }
        String m = req.getMethod();
        if (Web.isBff(req) && !"GET".equals(m) && !"HEAD".equals(m)) {
            if (!exactlyOneOrigin(req) || !json(req.getHeader("Content-Type"))) {
                var r = Web.error(req, new ChabiError(403, "forbidden_origin", "cross-site request refused"));
                res.setStatus(403);
                res.setContentType("application/json");
                res.getOutputStream().write(r.getBody());
                return;
            }
        }
        chain.doFilter(req, res);
    }
}
