/*
 * Licensed under MIT (https://github.com/ligoj/ligoj/blob/master/LICENSE)
 */
package org.ligoj.app.plugin.cognito.dao;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.containing;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.notContaining;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import jakarta.transaction.Transactional;

import org.apache.commons.io.IOUtils;
import org.apache.hc.core5.http.HttpStatus;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.ligoj.app.AbstractServerTest;
import org.ligoj.app.iam.CompanyOrg;
import org.ligoj.app.iam.IamConfiguration;
import org.ligoj.app.iam.IamProvider;
import org.ligoj.app.iam.ResourceOrg;
import org.ligoj.app.iam.UserOrg;
import org.ligoj.app.model.Node;
import org.ligoj.app.model.Parameter;
import org.ligoj.app.model.ParameterValue;
import org.ligoj.app.plugin.cognito.resource.CognitoPluginResource;
import org.ligoj.app.plugin.cognito.resource.IdCognitoCache;
import org.ligoj.app.plugin.id.dao.AbstractMemCacheRepository.CacheDataType;
import org.ligoj.app.plugin.id.dao.CacheCopyStateRepository;
import org.ligoj.app.plugin.id.model.CacheCopyState;
import org.ligoj.bootstrap.resource.system.configuration.ConfigurationResource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.test.annotation.Rollback;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.util.AopTestUtils;
import org.springframework.test.util.ReflectionTestUtils;

import com.github.tomakehurst.wiremock.matching.RequestPatternBuilder;

/**
 * Restart of the API: the Cognito identity data comes from the database copy while it is fresh, without listing the
 * pool again, and the daily full read keeps its time.
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration(locations = "classpath:/META-INF/spring/application-context-test.xml")
@Rollback
@Transactional
class CacheCognitoRestartTest extends AbstractServerTest {

	private static final String MOCK_URL = "http://localhost:" + MOCK_PORT + "/mock";

	private static final String JOHN = "00000000-0000-0000-0000-00000000";

	@Autowired
	private CacheCognitoRepository cache;

	@Autowired
	private CacheCopyStateRepository stateRepository;

	@Autowired
	private IamProvider[] iamProviders;

	@Autowired
	private ConfigurationResource configuration;

	@BeforeEach
	void prepareData() throws IOException {
		persistEntities("csv", new Class[] { Node.class, Parameter.class, ParameterValue.class }, StandardCharsets.UTF_8);
		cacheManager.getCache("id-configuration").clear();
		cacheManager.getCache("node-parameters").clear();
		cacheManager.getCache("iam-cognito-configuration").clear();
		cacheManager.getCache(IdCognitoCache.CACHE_DATA).clear();
		configuration.put(CognitoPluginResource.CONF_HOST, MOCK_URL);
		mockAws("DescribeUserPool", "cognito-describe-user-pool.json");
		mockAws("ListUsers", "cognito-list-users.json");
		httpServer.start();
	}

	private void mockAws(final String action, final String file) throws IOException {
		final var body = IOUtils.toString(new ClassPathResource("mock-server/aws/" + file).getInputStream(), StandardCharsets.UTF_8);
		httpServer.stubFor(post(urlEqualTo("/mock")).withHeader("x-amz-target", equalTo("AWSCognitoIdentityProviderService." + action))
				.willReturn(aResponse().withStatus(HttpStatus.SC_OK).withBody(body)));
	}

	private static RequestPatternBuilder listUsers() {
		return postRequestedFor(urlEqualTo("/mock")).withHeader("x-amz-target",
				equalTo("AWSCognitoIdentityProviderService.ListUsers"));
	}

	private IamConfiguration configuration() {
		return iamProviders[0].getConfiguration();
	}

	private UserCognitoRepository userRepository() {
		return (UserCognitoRepository) configuration().getUserRepository();
	}

	/**
	 * Simulate a restart: the memory and the cache marker are lost, the database stays. The requests sent so far are
	 * forgotten.
	 */
	private void restart() {
		final CacheCognitoRepository target = AopTestUtils.getTargetObject(cache);
		ReflectionTestUtils.setField(target, "data", null);
		cacheManager.getCache(IdCognitoCache.CACHE_DATA).clear();
		httpServer.resetRequests();
	}

	private CacheCopyState state() {
		return stateRepository.findById(configuration().getNode()).orElseThrow();
	}

	private void setLastFullRead(final Instant lastFullRead) {
		final var state = state();
		state.setLastFullRead(lastFullRead);
		stateRepository.saveAndFlush(state);
	}

	@SuppressWarnings("unchecked")
	private static <T extends ResourceOrg> Map<String, T> of(final Map<CacheDataType, Map<String, ? extends ResourceOrg>> data,
			final CacheDataType type) {
		return (Map<String, T>) data.get(type);
	}

	@Test
	void restartFromCopy() {
		final Map<String, UserOrg> before = of(cache.getData(), CacheDataType.USER);
		restart();
		final var data = cache.getData();
		httpServer.verify(0, postRequestedFor(urlEqualTo("/mock")));

		final Map<String, UserOrg> users = of(data, CacheDataType.USER);
		Assertions.assertEquals(before.keySet(), users.keySet());
		for (final var expected : before.values()) {
			final var user = users.get(expected.getId());
			Assertions.assertEquals(expected.getDn(), user.getDn());
			Assertions.assertEquals(expected.getFirstName(), user.getFirstName());
			Assertions.assertEquals(expected.getLastName(), user.getLastName());
			Assertions.assertEquals(expected.getLocalId(), user.getLocalId());
			Assertions.assertEquals(expected.getCompany(), user.getCompany());
			Assertions.assertEquals(expected.getMails(), user.getMails());
			Assertions.assertEquals(expected.isSecured(), user.isSecured());
			Assertions.assertEquals(expected.getLocked(), user.getLocked());
			Assertions.assertEquals(expected.getCustomAttributes(), user.getCustomAttributes());
		}
		Assertions.assertEquals("johnny", users.get(JOHN).getCustomAttributes().get("preferred_username"));

		// Only the pool company, no group
		final Map<String, CompanyOrg> companies = of(data, CacheDataType.COMPANY);
		Assertions.assertEquals(Set.of("kloudy"), companies.keySet());
		Assertions.assertEquals("pool=eu-west-1_12345678", companies.get("kloudy").getDn());
		Assertions.assertEquals("kloudy", companies.get("kloudy").getName());
		Assertions.assertEquals(Map.of(), data.get(CacheDataType.GROUP));
	}

	/**
	 * A listing stopped on a failed page keeps the users read in memory, but its copy is not trusted: the next restart
	 * lists the pool again.
	 */
	@Test
	void restartAfterIncompleteReadReadsCognito() throws IOException {
		mockAws("ListUsers", "cognito-list-users-page1.json");
		httpServer.stubFor(post(urlEqualTo("/mock")).atPriority(1).withRequestBody(containing("next-page"))
				.willReturn(aResponse().withStatus(HttpStatus.SC_SERVICE_UNAVAILABLE)));
		Assertions.assertEquals(Set.of(JOHN), of(cache.getData(), CacheDataType.USER).keySet());
		Assertions.assertTrue(stateRepository.findById(configuration().getNode()).isEmpty());

		// The pool is listed again from its first page
		restart();
		cache.getData();
		httpServer.verify(1, listUsers().withRequestBody(notContaining("PaginationToken")));
	}

	@Test
	void restartAfterTtlReadsCognito() {
		cache.getData();
		setLastFullRead(Instant.now().minus(Duration.ofDays(1)).minusSeconds(1));
		restart();
		final var start = Instant.now().minusSeconds(1);
		cache.getData();
		httpServer.verify(1, listUsers());
		Assertions.assertFalse(state().getLastFullRead().isBefore(start));
	}

	@Test
	void restartWithOtherConfigurationReadsCognito() {
		cache.getData();
		userRepository().setAttributeId("email");
		restart();
		final Map<String, UserOrg> users = of(cache.getData(), CacheDataType.USER);
		httpServer.verify(1, listUsers());
		Assertions.assertTrue(users.containsKey("john.doe@sample.com"));
	}

	@Test
	void dueFullReadRearmsTheMarker() {
		cache.getData();
		cache.arm(Instant.now().minus(Duration.ofDays(1)).minusSeconds(1).toEpochMilli());
		httpServer.resetRequests();
		cache.getData();
		httpServer.verify(1, listUsers());

		// The marker holds the new time: no other read
		httpServer.resetRequests();
		cache.getData();
		httpServer.verify(0, listUsers());
	}

	/**
	 * Without a CRON expression, the next full read is due one day, the TTL of the cache, after the last one.
	 */
	@Test
	void nextFullReadFromTheCache() {
		final var lastFullRead = Instant.parse("2026-11-10T08:00:00Z");
		Assertions.assertEquals(lastFullRead.plus(Duration.ofDays(1)), cache.getNextFullRead(lastFullRead));
	}

	/**
	 * Another node, region, endpoint, pool or user identifier attribute means another data set.
	 */
	@Test
	void fingerprintFollowsConfiguration() {
		final var target = AopTestUtils.<CacheCognitoRepository>getTargetObject(cache);
		final var configuration = configuration();
		final var before = target.fingerprint(configuration);
		Assertions.assertEquals(64, before.length());
		Assertions.assertEquals(before, target.fingerprint(configuration));

		final var other = new IamConfiguration();
		other.setNode("service:id:cognito:other");
		other.setUserRepository(configuration.getUserRepository());
		Assertions.assertNotEquals(before, target.fingerprint(other));

		final var users = userRepository();
		users.setAttributeId("email");
		Assertions.assertNotEquals(before, target.fingerprint(configuration));
		users.setAttributeId(CognitoPluginResource.DEFAULT_ATTRIBUTE_ID);
		Assertions.assertEquals(before, target.fingerprint(configuration));
		users.setPoolId("eu-west-1_other");
		Assertions.assertNotEquals(before, target.fingerprint(configuration));
		users.setPoolId("eu-west-1_12345678");
		users.setRegion("us-east-1");
		Assertions.assertNotEquals(before, target.fingerprint(configuration));
		users.setRegion("eu-west-1");
		users.setUrl("http://localhost/other");
		Assertions.assertNotEquals(before, target.fingerprint(configuration));
		users.setUrl(MOCK_URL);
		Assertions.assertEquals(before, target.fingerprint(configuration));
	}
}
