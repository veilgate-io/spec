package io.veilgate.interop;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Collections;
import java.util.Set;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;

/**
 * A stock Spring MVC application: one controller, /api/** → the downstream service, relayed
 * verbatim. Veilgate is added only by having veilgate-servlet on the classpath and setting
 * veilgate.token, so the controller sees ordinary requests whether or not they arrived through
 * the tunnel. Every header the controller receives is passed on, which lets the interop runner
 * check at the downstream that nothing of the outer tunnel hop survived.
 */
@SpringBootApplication
@RestController
public class ServletApp {

    /** Headers java.net.http sets itself and refuses to take from the caller. */
    private static final Set<String> RESTRICTED = Set.of("connection", "content-length", "expect", "host", "upgrade",
            "transfer-encoding", "keep-alive", "http2-settings");

    private final HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
    private final String downstream;

    public ServletApp(@Value("${downstream}") String downstream) {
        this.downstream = downstream.replaceAll("/+$", "");
    }

    public static void main(String[] args) {
        SpringApplication.run(ServletApp.class, args);
    }

    @RequestMapping("/api/**")
    ResponseEntity<byte[]> relay(HttpServletRequest request, @RequestBody(required = false) byte[] body)
            throws IOException, InterruptedException {
        String query = request.getQueryString();
        URI target = URI.create(downstream + request.getRequestURI() + (query == null ? "" : "?" + query));
        HttpRequest.Builder out = HttpRequest.newBuilder(target).method(request.getMethod(),
                body == null || body.length == 0 ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
        for (String name : Collections.list(request.getHeaderNames())) {
            if (RESTRICTED.contains(name.toLowerCase())) continue;
            for (String value : Collections.list(request.getHeaders(name))) out.header(name, value);
        }
        HttpResponse<byte[]> in = http.send(out.build(), HttpResponse.BodyHandlers.ofByteArray());
        ResponseEntity.BodyBuilder response = ResponseEntity.status(in.statusCode());
        in.headers().firstValue(HttpHeaders.CONTENT_TYPE).ifPresent(type -> response.header(HttpHeaders.CONTENT_TYPE, type));
        in.headers().firstValue("X-Trace").ifPresent(trace -> response.header("X-Trace", trace));
        return in.body().length == 0 ? response.build() : response.body(in.body());
    }
}
