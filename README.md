# Shared JWK Set cache: `JWK Set must not be null`

Minimal sample for a Spring Security 7.1 regression: `NimbusJwtDecoder`s that share one `Cache` (`withJwkSetUri(uri).cache(cache)`) fail with `JWK Set must not be null` once another decoder has filled the cache.

```
mvn test                                   # Spring Boot 4.1.3 / Spring Security 7.1.3: fails
mvn test -Dspring-security.version=7.0.6   # Spring Security 7.0.6: passes
```

The test starts a local JWK Set endpoint, creates two decoders with the same `ConcurrentMapCache`, and decodes one token with each.
