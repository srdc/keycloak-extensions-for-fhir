/*
 * (C) Copyright IBM Corp. 2026
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.alvearie.keycloak.config.util;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Map;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;

import java.io.StringReader;

import org.junit.jupiter.api.Test;

public class KeycloakConfigTest {

	@Test
	public void testResolveVariablesEscapesJsonSpecialCharacters() {
		String secret = "pa\"ss\\word\nwith\tcontrol";
		String json = KeycloakConfig.resolveVariables("{\"password\": \"${SMTP_PASSWORD}\"}", Map.of("SMTP_PASSWORD", secret));

		try (JsonReader reader = Json.createReader(new StringReader(json))) {
			JsonObject obj = reader.readObject();
			assertEquals(secret, obj.getString("password"));
		}
	}

	@Test
	public void testResolveVariablesKeepsPlainValuesAndUnknownVariables() {
		String json = KeycloakConfig.resolveVariables("{\"host\": \"${SMTP_HOST}\", \"user\": \"${SMTP_USER}\"}",
				Map.of("SMTP_HOST", "mailpit"));

		assertEquals("{\"host\": \"mailpit\", \"user\": \"${SMTP_USER}\"}", json);
	}
}
