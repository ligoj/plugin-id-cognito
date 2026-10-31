/*
 * Licensed under MIT (https://github.com/ligoj/ligoj/blob/master/LICENSE)
 */
package org.ligoj.app.plugin.cognito.auth;

import lombok.Builder;
import lombok.Getter;

import java.util.HashMap;
import java.util.Map;

/**
 * Query used to sign AWS V4 API Query
 */
@Builder
@Getter
public class AWS4SignatureQuery {

	/**
	 * AWS endpoint host.
	 */
	private String host;

	/**
	 * query path
	 */
	private String path;

	/**
	 * HTTP method such as "POST", "GET",... Default is "POST"
	 */
	@Builder.Default
	private String method = "POST";

	/**
	 * AWS service name: s3, ec2, ...
	 */
	private String service;
	/**
	 * region name : eu-west-1, ...
	 */
	private String region;
	/**
	 * AWS Access Key
	 */
	private String accessKey;
	/**
	 * AWS Secret Key
	 */
	private String secretKey;
	/**
	 * AWS session token, only for temporary credentials such as the ones provided by the EC2 instance profile or the
	 * ECS/Fargate task role. Signed within the request as {@code x-amz-security-token} header.
	 */
	private String sessionToken;
	/**
	 * query headers
	 */
	private Map<String, String> headers;
	/**
	 * query parameters
	 */
	private Map<String, String> queryParameters;
	/**
	 * query body
	 */
	private String body;

	/**
	 * Builder class: used to initialize some attributes with default values
	 */
	public static class AWS4SignatureQueryBuilder {
		/**
		 * query headers
		 */
		private Map<String, String> headers = new HashMap<>();

		/**
		 * query parameters
		 */
		private Map<String, String> queryParameters = new HashMap<>();
	}

	/**
	 * Return the host to sign: the given endpoint host, otherwise the regional host of the service.
	 *
	 * @return The corresponding host.
	 */
	public String getHost() {
		if (host != null) {
			return host;
		}
		return getService() + (getService().equals("s3") ? "-" : ".") + getRegion() + ".amazonaws.com";
	}

}
