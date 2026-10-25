/*
 * Licensed under MIT (https://github.com/ligoj/ligoj/blob/master/LICENSE)
 */
package org.ligoj.app.plugin.cognito.dao;

import java.util.ArrayList;
import java.util.Objects;
import java.util.stream.Collectors;

import javax.cache.annotation.CachePut;
import javax.cache.annotation.CacheResult;
import javax.cache.annotation.CacheValue;

import org.apache.commons.codec.digest.DigestUtils;
import org.ligoj.app.iam.IamConfiguration;
import org.ligoj.app.plugin.cognito.resource.IdCognitoCache;
import org.ligoj.app.plugin.id.dao.AbstractCopyMemCacheRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * In-memory Cognito data, read from the user pool and pushed into the identity cache of plugin-id (companies, users),
 * like the LDAP plug-in does. After a restart, the memory is rebuilt from the database copy of the last full read while
 * it is younger than the TTL of the {@value IdCognitoCache#CACHE_DATA} cache, without listing the pool.
 */
@Component
public class CacheCognitoRepository extends AbstractCopyMemCacheRepository {

	@Autowired
	protected CacheCognitoRepository self = this;

	@Override
	@CacheResult(cacheName = IdCognitoCache.CACHE_DATA)
	public long ensureCachedData() {
		return ensureData();
	}

	@Override
	@CachePut(cacheName = IdCognitoCache.CACHE_DATA)
	public void arm(@CacheValue final long lastFullRead) {
		// Only the cache entry is updated
	}

	@Override
	protected AbstractCopyMemCacheRepository self() {
		return self;
	}

	@Override
	protected String getCacheName() {
		return IdCognitoCache.CACHE_DATA;
	}

	/**
	 * Only a Cognito primary node has its copy here: another identity provider keeps its own cache.
	 */
	@Override
	protected boolean isProvider(final IamConfiguration configuration) {
		return configuration.getUserRepository() instanceof UserCognitoRepository;
	}

	/**
	 * A listing of the pool stopped on a failed page is incomplete: its users stay in memory, without a trusted copy.
	 */
	@Override
	protected boolean isComplete(final IamConfiguration configuration) {
		return ((UserCognitoRepository) configuration.getUserRepository()).isComplete();
	}

	/**
	 * Return the fingerprint of the configuration shaping the data: the node and the settings of the pool. Every
	 * Cognito attribute is read, there is no attribute name to add.
	 *
	 * @return The SHA-256 of these values, in hexadecimal.
	 */
	@Override
	protected String fingerprint(final IamConfiguration configuration) {
		final var values = new ArrayList<String>();
		values.add(configuration.getNode());
		values.addAll(((UserCognitoRepository) configuration.getUserRepository()).getSettings());
		return DigestUtils.sha256Hex(values.stream().map(Objects::toString).collect(Collectors.joining("\n")));
	}
}
