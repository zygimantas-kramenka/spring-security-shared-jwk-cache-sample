package com.example.sharedjwkcache;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Date;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.cache.Cache;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import static org.assertj.core.api.Assertions.assertThat;

class SharedJwkCacheTests {

	private RSAKey key;

	private HttpServer server;

	private String jwkSetUri;

	@BeforeEach
	void startJwkSetEndpoint() throws Exception {
		this.key = new RSAKeyGenerator(2048).keyID("k1").generate();
		byte[] jwks = new JWKSet(this.key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
		this.server = HttpServer.create(new InetSocketAddress(0), 0);
		this.server.createContext("/jwks", (exchange) -> {
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, jwks.length);
			exchange.getResponseBody().write(jwks);
			exchange.close();
		});
		this.server.start();
		this.jwkSetUri = "http://localhost:" + this.server.getAddress().getPort() + "/jwks";
	}

	@AfterEach
	void stopJwkSetEndpoint() {
		this.server.stop(0);
	}

	// Two decoders (for example two application instances) share one cache (for example Redis),
	// and both are created while the cache is still empty.
	@Test
	void decodersSharingACacheCanAllDecode() throws Exception {
		Cache sharedCache = new ConcurrentMapCache("jwks");
		JwtDecoder first = NimbusJwtDecoder.withJwkSetUri(this.jwkSetUri).cache(sharedCache).build();
		JwtDecoder second = NimbusJwtDecoder.withJwkSetUri(this.jwkSetUri).cache(sharedCache).build();
		String token = token();

		// cache miss: fetches the JWK set and stores it in the shared cache
		assertThat(first.decode(token).getSubject()).isEqualTo("user");
		// cache hit: fails on 7.1.x with "JWK Set must not be null"
		assertThat(second.decode(token).getSubject()).isEqualTo("user");
	}

	private String token() throws Exception {
		SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(),
				new JWTClaimsSet.Builder().subject("user")
					.expirationTime(new Date(System.currentTimeMillis() + 60_000))
					.build());
		jwt.sign(new RSASSASigner(this.key));
		return jwt.serialize();
	}

}
