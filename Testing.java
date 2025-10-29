java
        package com.gsk.torchbearer.sanity_tests;

import com.gsk.torchbearer.lib.AzureKeyVault;
import javax.net.ssl.*;
import java.io.FileInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import org.testng.annotations.Test;

@Test
public class CyberArkHttpClientTrustAll {

    public static void getpass() throws InterruptedException, IOException,
            KeyStoreException, CertificateException, NoSuchAlgorithmException,
            URISyntaxException, KeyManagementException, UnrecoverableKeyException {

        // Fetch credentials from Azure Key Vault
        var vault = new AzureKeyVault();
        var secret = vault.getKeyVaultSecret("GPA-Automation-Global-json");

        ObjectMapper mapper = new ObjectMapper();
        JsonNode json = mapper.readTree(secret);

        String cyberark_p12_pwd = json.get("cyberark_p12_pwd").asText();
        String cyberark_url = json.get("cyberark_url").asText();

        String keyStorePath = "C:/certs/gpacloudcert3.p12";  // Client cert
        String trustStorePath = "C:/certs/gsk_bundle_all.pem"; // Server/CA cert
        String keyStorePassword = cyberark_p12_pwd; // Password for .p12

        // Load client keystore (.p12)
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(keyStorePath)) {
            keyStore.load(fis, keyStorePassword.toCharArray());
        }

        // Load truststore (server.pem)
        KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
        trustStore.load(null, null);
        try (FileInputStream fis = new FileInputStream(trustStorePath)) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            java.security.cert.Certificate caCert = cf.generateCertificate(fis);
            trustStore.setCertificateEntry("servercert", caCert);
        }

        // Initialize KeyManager (client certificate)
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, keyStorePassword.toCharArray());

        // Initialize TrustManager (server certificate)
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);

        // Build SSLContext
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);

        // Build HttpClient with SSLContext
        HttpClient client = HttpClient.newBuilder()
                .sslContext(sslContext)
                .version(HttpClient.Version.HTTP_1_1)
                .build();

        // Build GET request
        HttpRequest request = HttpRequest.newBuilder()
                .uri(new URI(cyberark_url))
                .GET()
                .build();

        // Send request
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

        JsonNode json1 = mapper.readTree(response.body());
        String password = json1.get("Content").asText();

        System.out.println(password);
    }
}
