package com.dotran.oms.auth.infrastructure.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.web.servlet.config.annotation.ContentNegotiationConfigurer;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Every answer is JSON, whatever {@code Accept} asks for. Otherwise a client that takes only HTML makes the error handler
 * itself fail: the status and code are lost, and Spring logs the original exception, which can quote a password or token.
 */
@Configuration(proxyBeanMethods = false)
public class JsonOnlyConfig implements WebMvcConfigurer {

    @Override
    public void configureContentNegotiation(ContentNegotiationConfigurer configurer) {
        configurer.ignoreAcceptHeader(true).defaultContentType(MediaType.APPLICATION_JSON);
    }
}
