/*
 * (C) Copyright IBM Corp. 2026
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.alvearie.keycloak.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Collections;
import java.util.Map;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import org.keycloak.admin.client.resource.ClientResource;
import org.keycloak.admin.client.resource.ClientScopesResource;
import org.keycloak.admin.client.resource.ClientsResource;
import org.keycloak.admin.client.resource.RoleMappingResource;
import org.keycloak.admin.client.resource.RoleResource;
import org.keycloak.admin.client.resource.RoleScopeResource;
import org.keycloak.admin.client.resource.RolesResource;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.ClientScopeRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.userprofile.config.UPConfig;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.alvearie.keycloak.config.util.PropertyGroup;

public class KeycloakConfiguratorTest {

	@Test
	public void testParseCdsEndpointsReturnsEmptyListForMissingValue() {
		assertEquals(Collections.emptyList(), KeycloakConfigurator.parseCdsEndpoints(null));
		assertEquals(Collections.emptyList(), KeycloakConfigurator.parseCdsEndpoints("  "));
	}

	@Test
	public void testParseCdsEndpointsTrimsAndDeduplicatesEndpoints() {
		List<String> endpoints = KeycloakConfigurator.parseCdsEndpoints(
				" https://cds.example/a ,https://cds.example/b,, https://cds.example/a ");

		assertEquals(2, endpoints.size());
		assertEquals("https://cds.example/a", endpoints.get(0));
		assertEquals("https://cds.example/b", endpoints.get(1));
	}

	@Test
	public void testParseCdsEndpointsIgnoresUnresolvedPlaceholder() {
		assertEquals(Collections.emptyList(), KeycloakConfigurator.parseCdsEndpoints("${CDS_ENDPOINTS}"));
		assertEquals(Collections.emptyList(), KeycloakConfigurator.parseCdsEndpoints("${CDS_ENDPOINTS:-}"));
	}

	@Test
	public void testCdsEndpointAudienceMapperNameIsStable() {
		String mapperName = KeycloakConfigurator.getCdsEndpointAudienceMapperName(
				"http://repofyr:8000/cds/cds-services/smart2");

		assertEquals(mapperName, KeycloakConfigurator.getCdsEndpointAudienceMapperName(
				"http://repofyr:8000/cds/cds-services/smart2"));
		assertEquals("CDS Endpoint Audience Mapper - /smart2", mapperName);
		assertTrue(mapperName.startsWith(KeycloakConfigurator.CDS_ENDPOINT_AUDIENCE_MAPPER_PREFIX));
	}

	@Test
	public void testCdsEndpointMapperSuffixFallsBackToRawEndpoint() {
		assertEquals("not a url", KeycloakConfigurator.getCdsEndpointMapperSuffix("not a url"));
	}

	@Test
	public void testClientScopeMappingsAreSyncedBeforeFullScopeAllowed() throws Exception {
		ClientsResource clients = mock(ClientsResource.class);
		ClientResource clientResource = mock(ClientResource.class);
		RoleMappingResource scopeMappings = mock(RoleMappingResource.class);
		RoleScopeResource realmLevelScope = mock(RoleScopeResource.class);
		RolesResource roles = mock(RolesResource.class);
		RoleResource patientRoleResource = mock(RoleResource.class);

		ClientRepresentation client = new ClientRepresentation();
		client.setId("client-id");
		client.setClientId("esc-mobile");
		RoleRepresentation existingRole = new RoleRepresentation();
		existingRole.setName("out-of-band");
		RoleRepresentation patientRole = new RoleRepresentation();
		patientRole.setName("patient");

		when(clients.findAll()).thenReturn(List.of(client));
		when(clients.get("client-id")).thenReturn(clientResource);
		when(clientResource.getScopeMappings()).thenReturn(scopeMappings);
		when(scopeMappings.realmLevel()).thenReturn(realmLevelScope);
		when(realmLevelScope.listAll()).thenReturn(List.of(existingRole));
		when(roles.get("patient")).thenReturn(patientRoleResource);
		when(patientRoleResource.toRepresentation()).thenReturn(patientRole);

		JsonObject clientsJson = Json.createObjectBuilder()
				.add("esc-mobile", Json.createObjectBuilder()
						.add("fullScopeAllowed", false)
						.add("scopeMappings", Json.createObjectBuilder()
								.add("realmRoles", Json.createArrayBuilder().add("patient"))))
				.build();
		PropertyGroup clientsPg = new PropertyGroup(clientsJson);

		new KeycloakConfigurator(null).syncClientRealmRoleMappings(clients, roles, clientsPg);

		InOrder order = inOrder(realmLevelScope, clientResource);
		order.verify(realmLevelScope).remove(List.of(existingRole));
		order.verify(realmLevelScope).add(List.of(patientRole));
		order.verify(clientResource).update(client);
		assertFalse(client.isFullScopeAllowed());
	}

	@Test
	public void testClientFullScopeAllowedIsNotWrittenWhenUnset() throws Exception {
		ClientsResource clients = mock(ClientsResource.class);
		ClientResource clientResource = mock(ClientResource.class);
		ClientRepresentation client = new ClientRepresentation();
		client.setId("client-id");
		client.setClientId("esc-mobile");

		when(clients.findAll()).thenReturn(List.of(client));
		when(clients.get("client-id")).thenReturn(clientResource);

		JsonObject clientsJson = Json.createObjectBuilder()
				.add("esc-mobile", Json.createObjectBuilder())
				.build();

		new KeycloakConfigurator(null).syncClientRealmRoleMappings(
				clients, mock(RolesResource.class), new PropertyGroup(clientsJson));

		verify(clientResource, never()).update(client);
	}

	@Test
	public void testUnmanagedAttributePolicyDefaultsToEnabled() {
		assertEquals(UPConfig.UnmanagedAttributePolicy.ENABLED, KeycloakConfigurator.parseUnmanagedAttributePolicy(null));
	}

	@Test
	public void testUnmanagedAttributePolicyIsParsed() {
		assertEquals(UPConfig.UnmanagedAttributePolicy.ADMIN_EDIT, KeycloakConfigurator.parseUnmanagedAttributePolicy("ADMIN_EDIT"));
		assertEquals(UPConfig.UnmanagedAttributePolicy.ADMIN_VIEW, KeycloakConfigurator.parseUnmanagedAttributePolicy("ADMIN_VIEW"));
		assertEquals(UPConfig.UnmanagedAttributePolicy.ENABLED, KeycloakConfigurator.parseUnmanagedAttributePolicy("ENABLED"));
		assertNull(KeycloakConfigurator.parseUnmanagedAttributePolicy("DISABLED"));
	}

	@Test
	public void testSmtpServerValuesAreCopiedAsStrings() throws Exception {
		JsonObject smtpJson = Json.createObjectBuilder()
				.add("host", "mailpit")
				.add("port", "1025")
				.add("auth", false)
				.add("replyTo", "")
				.build();

		Map<String, String> smtpServer = KeycloakConfigurator.toSmtpServerMap(new PropertyGroup(smtpJson));

		assertEquals(Map.of("host", "mailpit", "port", "1025", "auth", "false", "replyTo", ""), smtpServer);
	}

	@Test
	public void testTokenAndSessionSettingsAreApplied() throws Exception {
		JsonObject realmJson = Json.createObjectBuilder()
				.add("accessTokenLifespan", 300)
				.add("ssoSessionIdleTimeout", 1800)
				.add("ssoSessionMaxLifespan", 36000)
				.add("offlineSessionIdleTimeout", 2592000)
				.add("offlineSessionMaxLifespanEnabled", true)
				.add("offlineSessionMaxLifespan", 7776000)
				.add("revokeRefreshToken", true)
				.add("refreshTokenMaxReuse", 0)
				.build();
		RealmRepresentation realm = new RealmRepresentation();

		KeycloakConfigurator.applyTokenAndSessionSettings(realm, new PropertyGroup(realmJson));

		assertEquals(300, realm.getAccessTokenLifespan());
		assertEquals(1800, realm.getSsoSessionIdleTimeout());
		assertEquals(36000, realm.getSsoSessionMaxLifespan());
		assertEquals(2592000, realm.getOfflineSessionIdleTimeout());
		assertTrue(realm.getOfflineSessionMaxLifespanEnabled());
		assertEquals(7776000, realm.getOfflineSessionMaxLifespan());
		assertTrue(realm.getRevokeRefreshToken());
		assertEquals(0, realm.getRefreshTokenMaxReuse());
	}

	@Test
	public void testUnsetTokenAndSessionSettingsKeepServerValues() throws Exception {
		RealmRepresentation realm = new RealmRepresentation();
		realm.setSsoSessionMaxLifespan(36000);
		realm.setOfflineSessionIdleTimeout(2592000);
		realm.setRevokeRefreshToken(false);

		KeycloakConfigurator.applyTokenAndSessionSettings(realm, new PropertyGroup(Json.createObjectBuilder().build()));

		assertEquals(36000, realm.getSsoSessionMaxLifespan());
		assertEquals(2592000, realm.getOfflineSessionIdleTimeout());
		assertFalse(realm.getRevokeRefreshToken());
		assertNull(realm.getAccessTokenLifespan());
		assertNull(realm.getOfflineSessionMaxLifespanEnabled());
		assertNull(realm.getRefreshTokenMaxReuse());
	}

	@Test
	public void testBruteForceSettingsAreApplied() throws Exception {
		JsonObject realmJson = Json.createObjectBuilder()
				.add("bruteForceProtected", true)
				.add("permanentLockout", false)
				.add("failureFactor", 5)
				.add("waitIncrementSeconds", 60)
				.add("maxFailureWaitSeconds", 900)
				.add("maxDeltaTimeSeconds", 43200)
				.build();
		RealmRepresentation realm = new RealmRepresentation();

		KeycloakConfigurator.applyBruteForceSettings(realm, new PropertyGroup(realmJson));

		assertTrue(realm.isBruteForceProtected());
		assertFalse(realm.isPermanentLockout());
		assertEquals(5, realm.getFailureFactor());
		assertEquals(60, realm.getWaitIncrementSeconds());
		assertEquals(900, realm.getMaxFailureWaitSeconds());
		assertEquals(43200, realm.getMaxDeltaTimeSeconds());
	}

	@Test
	public void testUnsetBruteForceSettingsKeepServerValues() throws Exception {
		RealmRepresentation realm = new RealmRepresentation();
		realm.setBruteForceProtected(true);
		realm.setFailureFactor(3);

		KeycloakConfigurator.applyBruteForceSettings(realm, new PropertyGroup(Json.createObjectBuilder().build()));

		assertTrue(realm.isBruteForceProtected());
		assertEquals(3, realm.getFailureFactor());
		assertNull(realm.isPermanentLockout());
		assertNull(realm.getWaitIncrementSeconds());
		assertNull(realm.getMaxFailureWaitSeconds());
		assertNull(realm.getMaxDeltaTimeSeconds());
	}

	@Test
	public void testOptionalClientScopeNoLongerConfiguredIsRemovedAsOptional() throws Exception {
		ClientsResource clients = mock(ClientsResource.class);
		ClientResource clientResource = mock(ClientResource.class);
		ClientScopesResource clientScopes = mock(ClientScopesResource.class);

		ClientRepresentation client = new ClientRepresentation();
		client.setId("client-id");
		client.setClientId("esc-admin");
		ClientScopeRepresentation escApi = clientScope("scope-esc-api", "esc_api");
		ClientScopeRepresentation offlineAccess = clientScope("scope-offline", "offline_access");

		when(clients.findAll()).thenReturn(List.of(client));
		when(clients.get("client-id")).thenReturn(clientResource);
		when(clientScopes.findAll()).thenReturn(List.of(escApi, offlineAccess));
		when(clientResource.getOptionalClientScopes()).thenReturn(List.of(escApi, offlineAccess));

		JsonObject clientJson = Json.createObjectBuilder()
				.add("publicClient", true)
				.add("optionalClientScopes", Json.createArrayBuilder().add("esc_api"))
				.build();

		new KeycloakConfigurator(null).initializeClient(clients, clientScopes, "esc-admin", new PropertyGroup(clientJson));

		verify(clientResource).removeOptionalClientScope("scope-offline");
		verify(clientResource, never()).removeOptionalClientScope("scope-esc-api");
		verify(clientResource, never()).removeDefaultClientScope("scope-offline");
		verify(clientResource, never()).addOptionalClientScope("scope-esc-api");
	}

	private static ClientScopeRepresentation clientScope(String id, String name) {
		ClientScopeRepresentation clientScope = new ClientScopeRepresentation();
		clientScope.setId(id);
		clientScope.setName(name);
		return clientScope;
	}
}
