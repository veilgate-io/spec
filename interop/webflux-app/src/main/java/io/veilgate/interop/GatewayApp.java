package io.veilgate.interop;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;

/**
 * A stock Spring Cloud Gateway: one route, /api/** → the downstream service. Veilgate is added
 * only by having the library on the classpath and setting veilgate.token.
 */
@SpringBootApplication
public class GatewayApp {

    public static void main(String[] args) {
        SpringApplication.run(GatewayApp.class, args);
    }

    @Bean
    RouteLocator routes(RouteLocatorBuilder builder, @Value("${downstream}") String downstream) {
        return builder.routes()
                .route("api", r -> r.path("/api/**").uri(downstream))
                .build();
    }
}
