package com.example.chabi.fullstack;

import com.example.chabi.fullstack.chabi.ChabiClient;
import com.example.chabi.fullstack.chabi.RestChabiClient;
import jakarta.servlet.DispatcherType;
import java.nio.file.Path;
import java.time.Clock;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.client.RestClient;

/**
 * The backend of the Next.js + Java full-stack example: the backend-for-frontend (/bff) and the
 * notes resource server (/api), calling Chabi through {@link ChabiClient}.
 *
 * <p>Settings come from the environment, or a .env file in the working directory (the
 * environment wins); see CONTRACT.md section 2.2 and .env.example.
 */
@SpringBootApplication
public class Application {

    public static void main(String[] args) {
        Config cfg;
        try {
            cfg = Config.load(System.getenv(), Path.of(".env"));
        } catch (Config.Invalid e) {
            System.err.println("error: " + e.getMessage());
            System.exit(2);
            return;
        }
        if (!"rest".equals(cfg.transport())) {
            System.err.println("error: CHABI_TRANSPORT " + cfg.transport() + " is not built into this backend yet; use rest");
            System.exit(2);
            return;
        }
        SpringApplication app = new SpringApplication(Application.class);
        app.setDefaultProperties(Map.of(
                "server.address", cfg.listenHost(),
                "server.port", String.valueOf(cfg.listenPort())));
        app.addInitializers(c -> c.getBeanFactory().registerSingleton("config", cfg));
        app.run(args);
    }

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    ChabiClient chabiClient(Config cfg) {
        return RestChabiClient.create(cfg);
    }

    /** The key set over HTTP, whatever the transport (CONTRACT.md section 10.13). */
    @Bean
    Jwks jwks(Config cfg, Clock clock) {
        RestClient http = RestClient.builder().requestFactory(RestChabiClient.requestFactory()).build();
        String url = cfg.chabiUrl() + "/.well-known/jwks.json";
        return new Jwks(() -> http.get().uri(url).retrieve().body(String.class), clock, cfg.alg());
    }

    @Bean
    TokenVerifier tokenVerifier(Config cfg, Jwks jwks, Clock clock) {
        return new TokenVerifier(cfg, jwks, clock);
    }

    @Bean
    Cookies cookies(Config cfg, Clock clock) {
        return new Cookies(cfg, clock);
    }

    @Bean
    Refresher refresher(ChabiClient chabi, Clock clock) {
        return new Refresher(chabi, clock);
    }

    /**
     * Sweeps the refresh map every 10 seconds, so refresh tokens do not stay in memory while the
     * backend is idle. Shut down with the application context.
     */
    @Bean(destroyMethod = "shutdownNow")
    ScheduledExecutorService refreshSweeper(Refresher refresher) {
        ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "refresh-sweeper");
            t.setDaemon(true);
            return t;
        });
        refresher.startSweeping(timer, Refresher.REMEMBER);
        return timer;
    }

    @Bean
    Notes notes(Clock clock) {
        return new Notes(clock);
    }

    /** Headers first, on every response including errors. */
    @Bean
    FilterRegistrationBean<SecurityHeaders> securityHeaders(Config cfg) {
        FilterRegistrationBean<SecurityHeaders> r = new FilterRegistrationBean<>(new SecurityHeaders(cfg));
        r.setOrder(Ordered.HIGHEST_PRECEDENCE);
        r.setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.ERROR);
        return r;
    }

    /** The cross-site check, before routing and before Spring Security. */
    @Bean
    FilterRegistrationBean<CsrfFilter> csrfFilter(Config cfg) {
        FilterRegistrationBean<CsrfFilter> r = new FilterRegistrationBean<>(new CsrfFilter(cfg));
        r.setOrder(Ordered.HIGHEST_PRECEDENCE + 1);
        return r;
    }

    /**
     * Spring Security is here for its JWT decoder; its filters are switched off so the
     * contract's own rules (CsrfFilter, SecurityHeaders, the sealed cookie, the bearer check in
     * ResourceController) are the only ones in play: no HTTP session, no security cookies, no
     * extra headers, no login or logout pages.
     */
    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
                .authorizeHttpRequests(a -> a.anyRequest().permitAll())
                .csrf(c -> c.disable())
                .headers(h -> h.disable())
                .cors(c -> c.disable())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(r -> r.disable())
                .securityContext(s -> s.disable())
                .formLogin(f -> f.disable())
                .httpBasic(b -> b.disable())
                .logout(l -> l.disable())
                .anonymous(a -> a.disable())
                .build();
    }
}
