package com.acme.cxf;

import com.acme.cxf.api.HelloService;
import com.acme.cxf.impl.HelloServiceImpl;
import com.acme.cxf.model.Person;
import com.acme.cxf.security.CryptoPasswordCallback;
import com.acme.cxf.security.UTPasswordCallback;
import org.apache.cxf.configuration.jsse.TLSClientParameters;
import org.apache.cxf.configuration.jsse.TLSServerParameters;
import org.apache.cxf.configuration.security.ClientAuthentication;
import org.apache.cxf.endpoint.Client;
import org.apache.cxf.endpoint.Server;
import org.apache.cxf.frontend.ClientProxy;
import org.apache.cxf.jaxws.JaxWsProxyFactoryBean;
import org.apache.cxf.jaxws.JaxWsServerFactoryBean;
import org.apache.cxf.transport.http.HTTPConduit;
import org.apache.cxf.transport.http_jetty.JettyHTTPServerEngineFactory;
import org.apache.cxf.ws.security.wss4j.WSS4JInInterceptor;
import org.apache.cxf.ws.security.wss4j.WSS4JOutInterceptor;
import org.junit.jupiter.api.*;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.security.KeyStore;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests d'intégration pour le service SOAP sécurisé
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
public class HelloServiceIntegrationTest {
    
    private static final int HTTPS_PORT = 9443;
    private static final String KEYSTORE_PASSWORD = "changeit";
    private static Server server;
    
    @BeforeAll
    static void setUp() throws Exception {
        // Démarrer le serveur HTTPS sécurisé pour les tests
        startSecureServer();
    }
    
    @AfterAll
    static void tearDown() {
        if (server != null) {
            server.stop();
            server.destroy();
        }
    }
    
    private static void startSecureServer() throws Exception {
        // Configuration HTTPS
        configureHTTPS();
        
        JaxWsServerFactoryBean factory = new JaxWsServerFactoryBean();
        factory.setServiceClass(HelloServiceImpl.class);
        factory.setAddress("https://localhost:" + HTTPS_PORT + "/services/hello-test");
        
        // Intercepteur WS-Security entrant (PasswordDigest + Signature)
        factory.getInInterceptors().add(createServerInInterceptor());
        
        // Intercepteur WS-Security sortant (Signature)
        factory.getOutInterceptors().add(createServerOutInterceptor());
        
        server = factory.create();
        System.out.println("Test server started on https://localhost:" + HTTPS_PORT + "/services/hello-test");
    }
    
    private static void configureHTTPS() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("JKS");
        try (InputStream is = HelloServiceIntegrationTest.class.getClassLoader()
                .getResourceAsStream("server-keystore.jks")) {
            keyStore.load(is, KEYSTORE_PASSWORD.toCharArray());
        }
        
        KeyStore trustStore = KeyStore.getInstance("JKS");
        try (InputStream is = HelloServiceIntegrationTest.class.getClassLoader()
                .getResourceAsStream("server-truststore.jks")) {
            trustStore.load(is, KEYSTORE_PASSWORD.toCharArray());
        }
        
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, KEYSTORE_PASSWORD.toCharArray());
        
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);
        
        TLSServerParameters tlsParams = new TLSServerParameters();
        tlsParams.setKeyManagers(kmf.getKeyManagers());
        tlsParams.setTrustManagers(tmf.getTrustManagers());
        
        ClientAuthentication clientAuth = new ClientAuthentication();
        clientAuth.setWant(false);
        clientAuth.setRequired(false);
        tlsParams.setClientAuthentication(clientAuth);
        
        JettyHTTPServerEngineFactory factory = new JettyHTTPServerEngineFactory();
        factory.setTLSServerParametersForPort(HTTPS_PORT, tlsParams);
    }
    
    private static WSS4JInInterceptor createServerInInterceptor() {
        Map<String, Object> inProps = new HashMap<>();
        inProps.put("action", "UsernameToken Signature");
        inProps.put("passwordType", "PasswordDigest");
        
        Map<String, String> passwords = Map.of(
            "student", "secret123",
            "server", "changeit",
            "client", "changeit"
        );
        inProps.put("passwordCallbackRef", new CryptoPasswordCallback(passwords));
        inProps.put("signaturePropFile", "server-crypto.properties");
        
        return new WSS4JInInterceptor(inProps);
    }
    
    private static WSS4JOutInterceptor createServerOutInterceptor() {
        Map<String, Object> outProps = new HashMap<>();
        outProps.put("action", "Signature");
        outProps.put("signatureUser", "server");
        
        Map<String, String> passwords = Map.of("server", "changeit");
        outProps.put("passwordCallbackRef", new CryptoPasswordCallback(passwords));
        outProps.put("signaturePropFile", "server-crypto.properties");
        outProps.put("signatureParts", "{Element}{http://schemas.xmlsoap.org/soap/envelope/}Body");
        
        return new WSS4JOutInterceptor(outProps);
    }
    
    private HelloService createSecureClient() throws Exception {
        JaxWsProxyFactoryBean factory = new JaxWsProxyFactoryBean();
        factory.setServiceClass(HelloService.class);
        factory.setAddress("https://localhost:" + HTTPS_PORT + "/services/hello-test");
        
        factory.getOutInterceptors().add(createClientOutInterceptor());
        factory.getInInterceptors().add(createClientInInterceptor());
        
        HelloService service = (HelloService) factory.create();
        
        // Configuration HTTPS client
        Client client = ClientProxy.getClient(service);
        HTTPConduit httpConduit = (HTTPConduit) client.getConduit();
        
        TLSClientParameters tlsParams = new TLSClientParameters();
        tlsParams.setDisableCNCheck(true);
        
        KeyStore keyStore = KeyStore.getInstance("JKS");
        try (InputStream is = getClass().getClassLoader().getResourceAsStream("client-keystore.jks")) {
            keyStore.load(is, KEYSTORE_PASSWORD.toCharArray());
        }
        
        KeyStore trustStore = KeyStore.getInstance("JKS");
        try (InputStream is = getClass().getClassLoader().getResourceAsStream("client-truststore.jks")) {
            trustStore.load(is, KEYSTORE_PASSWORD.toCharArray());
        }
        
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, KEYSTORE_PASSWORD.toCharArray());
        tlsParams.setKeyManagers(kmf.getKeyManagers());
        
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);
        tlsParams.setTrustManagers(tmf.getTrustManagers());
        
        httpConduit.setTlsClientParameters(tlsParams);
        
        return service;
    }
    
    private WSS4JOutInterceptor createClientOutInterceptor() {
        Map<String, Object> outProps = new HashMap<>();
        outProps.put("action", "UsernameToken Signature");
        outProps.put("user", "student");
        outProps.put("passwordType", "PasswordDigest");
        outProps.put("signatureUser", "client");
        
        Map<String, String> passwords = Map.of(
            "student", "secret123",
            "client", "changeit"
        );
        outProps.put("passwordCallbackRef", new CryptoPasswordCallback(passwords));
        outProps.put("signaturePropFile", "client-crypto.properties");
        outProps.put("signatureParts", "{Element}{http://schemas.xmlsoap.org/soap/envelope/}Body");
        
        return new WSS4JOutInterceptor(outProps);
    }
    
    private WSS4JInInterceptor createClientInInterceptor() {
        Map<String, Object> inProps = new HashMap<>();
        inProps.put("action", "Signature");
        
        Map<String, String> passwords = Map.of("server", "changeit");
        inProps.put("passwordCallbackRef", new CryptoPasswordCallback(passwords));
        inProps.put("signaturePropFile", "client-crypto.properties");
        
        return new WSS4JInInterceptor(inProps);
    }
    
    @Test
    @Order(1)
    @DisplayName("Test SayHello avec sécurité complète (HTTPS + PasswordDigest + Signature)")
    void testSayHelloWithFullSecurity() throws Exception {
        // Given
        HelloService service = createSecureClient();
        String name = "TestUser";
        
        // When
        String result = service.sayHello(name);
        
        // Then
        assertNotNull(result);
        assertEquals("Bonjour, TestUser", result);
        System.out.println("✓ SayHello avec sécurité: " + result);
    }
    
    @Test
    @Order(2)
    @DisplayName("Test FindPerson avec sécurité complète (HTTPS + PasswordDigest + Signature)")
    void testFindPersonWithFullSecurity() throws Exception {
        // Given
        HelloService service = createSecureClient();
        String personId = "P-123";
        
        // When
        Person person = service.findPersonById(personId);
        
        // Then
        assertNotNull(person);
        assertEquals(personId, person.getId());
        assertEquals("Ada Lovelace", person.getName());
        assertEquals(36, person.getAge());
        System.out.println("✓ FindPerson avec sécurité: " + person.getName() + " (ID: " + person.getId() + ")");
    }
    
    @Test
    @Order(3)
    @DisplayName("Test SayHello avec nom null")
    void testSayHelloWithNullName() throws Exception {
        // Given
        HelloService service = createSecureClient();
        
        // When
        String result = service.sayHello(null);
        
        // Then
        assertNotNull(result);
        assertEquals("Bonjour, inconnu", result);
        System.out.println("✓ SayHello avec null: " + result);
    }
    
    @Test
    @Order(4)
    @DisplayName("Test plusieurs appels successifs (vérification stabilité)")
    void testMultipleCalls() throws Exception {
        // Given
        HelloService service = createSecureClient();
        
        // When & Then
        for (int i = 1; i <= 5; i++) {
            String result = service.sayHello("User" + i);
            assertEquals("Bonjour, User" + i, result);
        }
        System.out.println("✓ 5 appels successifs réussis");
    }
}

