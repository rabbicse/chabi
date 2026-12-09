package com.example.chabi.fullstack;

import com.example.chabi.fullstack.chabi.ChabiError;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Set;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/**
 * Every failure in the shape of CONTRACT.md section 8.1. Cookie changes made before the failure
 * (a cleared session cookie, for one) are written with the error.
 */
@RestControllerAdvice
public class ErrorAdvice {

    private static final Logger log = LoggerFactory.getLogger(ErrorAdvice.class);

    @ExceptionHandler(ChabiError.class)
    public ResponseEntity<byte[]> chabi(ChabiError e, HttpServletRequest req, HttpServletResponse res) {
        Cookies.flush(req, res);
        return Web.error(req, e);
    }

    @ExceptionHandler({NoHandlerFoundException.class, NoResourceFoundException.class})
    public ResponseEntity<byte[]> notFound(Exception e, HttpServletRequest req) {
        return Web.error(req, new ChabiError(404, "not_found", "not found"));
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<byte[]> method(HttpRequestMethodNotSupportedException e, HttpServletRequest req,
            HttpServletResponse res) {
        Set<HttpMethod> allowed = e.getSupportedHttpMethods();
        if (allowed != null && !allowed.isEmpty()) {
            res.setHeader(HttpHeaders.ALLOW, allowed.stream().map(HttpMethod::name).sorted().collect(Collectors.joining(", ")));
        }
        return Web.error(req, new ChabiError(405, "method_not_allowed", "method not allowed"));
    }

    /** Anything else: logged by type only (messages could hold request data), answered generically. */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<byte[]> other(Exception e, HttpServletRequest req, HttpServletResponse res) {
        log.error("unexpected failure: {}", e.getClass().getName());
        Cookies.flush(req, res);
        return Web.error(req, new ChabiError(500, "internal_error", "internal error"));
    }
}
