package com.acme.cxf.client;

import com.acme.cxf.api.HelloService;
import com.acme.cxf.model.Person;
import com.acme.cxf.security.CryptoPasswordCallback;
import org.apache.cxf.configuration.jsse.TLSClientParameters;
import org.apache.cxf.endpoint.Client;
import org.apache.cxf.frontend.ClientProxy;
import org.apache.cxf.jaxws.JaxWsProxyFactoryBean;
import org.apache.cxf.transport.http.HTTPConduit;
import org.apache.cxf.ws.security.wss4j.WSS4JInInterceptor;
import org.apache.cxf.ws.security.wss4j.WSS4JOutInterceptor;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.security.KeyStore;
import java.util.HashMap;
import java.util.Map;

/**
 * Client SOAP sécurisé avancé avec:
 * - HTTPS (TLS)
 * - WS-Security UsernameToken avec PasswordDigest
 * - Signature numérique des messages
 * - Chiffrement des éléments sensibles
 */
public class SecureClientAdvanced {
    
    private static final String ENDPOINT_URL = "https://localhost:8443/services/hello-advanced";
    private static final String KEYSTORE_PASSWORD = "changeit";
    
    public static void main(String[] args) throws Exception {
        HelloService service = createSecureClient();
        
        System.out.println("=================================================");
        System.out.println("Client SOAP Sécurisé Avancé");
        System.out.println("=================================================");
        System.out.println("Endpoint: " + ENDPOINT_URL);
        System.out.println("");
        
        // Test SayHello
        System.out.println("Test SayHello:");
        String greeting = service.sayHello("ClientSecure");
        System.out.println("  Réponse: " + greeting);
        System.out.println("");
        
        // Test FindPerson
        System.out.println("Test FindPerson:");
        Person person = service.findPersonById("P-999");
        System.out.println("  ID: " + person.getId());
        System.out.println("  Nom: " + person.getName());
        System.out.println("  Age: " + person.getAge());
        
        System.out.println("");
        System.out.println("=================================================");
        System.out.println("Tests réussis avec sécurité complète!");
        System.out.println("=================================================");
    }
    
    /**
     * Crée un client SOAP sécurisé avec toutes les fonctionnalités de sécurité
     */
    public static HelloService createSecureClient() throws Exception {
        JaxWsProxyFactoryBean factory = new JaxWsProxyFactoryBean();
        factory.setServiceClass(HelloService.class);
        factory.setAddress(ENDPOINT_URL);
        
        // Intercepteurs WS-Security sortants
        factory.getOutInterceptors().add(createOutInterceptor());
        
        // Intercepteurs WS-Security entrants
        factory.getInInterceptors().add(createInInterceptor());
        
        HelloService service = (HelloService) factory.create();
        
        // Configuration HTTPS
        Client client = ClientProxy.getClient(service);
        HTTPConduit httpConduit = (HTTPConduit) client.getConduit();
        
        TLSClientParameters tlsParams = new TLSClientParameters();
        tlsParams.setDisableCNCheck(true); // Désactiver la vérification CN pour localhost
        
        // Charger le keystore client
        KeyStore keyStore = KeyStore.getInstance("JKS");
        try (InputStream is = SecureClientAdvanced.class.getClassLoader()
                .getResourceAsStream("client-keystore.jks")) {
            keyStore.load(is, KEYSTORE_PASSWORD.toCharArray());
        }
        
        // Charger le truststore client
        KeyStore trustStore = KeyStore.getInstance("JKS");
        try (InputStream is = SecureClientAdvanced.class.getClassLoader()
                .getResourceAsStream("client-truststore.jks")) {
            trustStore.load(is, KEYSTORE_PASSWORD.toCharArray());
        }
        
        // Configuration KeyManager
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, KEYSTORE_PASSWORD.toCharArray());
        tlsParams.setKeyManagers(kmf.getKeyManagers());
        
        // Configuration TrustManager
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);
        tlsParams.setTrustManagers(tmf.getTrustManagers());
        
        httpConduit.setTlsClientParameters(tlsParams);
        
        return service;
    }
    
    /**
     * Crée l'intercepteur WS-Security pour les requêtes sortantes
     * - Ajoute UsernameToken avec PasswordDigest
     * - Signe le message
     * - Chiffre les éléments sensibles
     */
    private static WSS4JOutInterceptor createOutInterceptor() {
        Map<String, Object> outProps = new HashMap<>();
        
        // Actions: UsernameToken + Signature + Chiffrement
        outProps.put("action", "UsernameToken Signature Encrypt");
        
        // Utilisateur pour UsernameToken
        outProps.put("user", "student");
        
        // Type de mot de passe: PasswordDigest
        outProps.put("passwordType", "PasswordDigest");
        
        // Alias pour la signature
        outProps.put("signatureUser", "client");
        
        // Alias pour le chiffrement (clé publique du serveur)
        outProps.put("encryptionUser", "server");
        
        // Callback pour les mots de passe
        Map<String, String> passwords = Map.of(
            "student", "secret123",
            "client", "changeit",
            "server", "changeit"
        );
        outProps.put("passwordCallbackRef", new CryptoPasswordCallback(passwords));
        
        // Configuration crypto
        outProps.put("signaturePropFile", "client-crypto.properties");
        outProps.put("encryptionPropFile", "client-crypto.properties");
        
        // Parties à signer
        outProps.put("signatureParts", "{Element}{http://schemas.xmlsoap.org/soap/envelope/}Body");
        
        // Parties à chiffrer
        outProps.put("encryptionParts", "{Content}{http://schemas.xmlsoap.org/soap/envelope/}Body");
        
        return new WSS4JOutInterceptor(outProps);
    }
    
    /**
     * Crée l'intercepteur WS-Security pour les réponses entrantes
     * - Vérifie la signature
     * - Déchiffre les éléments chiffrés
     */
    private static WSS4JInInterceptor createInInterceptor() {
        Map<String, Object> inProps = new HashMap<>();
        
        // Actions: Vérifier signature + Déchiffrer
        inProps.put("action", "Signature Encrypt");
        
        // Callback pour les mots de passe
        Map<String, String> passwords = Map.of(
            "client", "changeit",
            "server", "changeit"
        );
        inProps.put("passwordCallbackRef", new CryptoPasswordCallback(passwords));
        
        // Configuration crypto
        inProps.put("signaturePropFile", "client-crypto.properties");
        inProps.put("decryptionPropFile", "client-crypto.properties");
        
        return new WSS4JInInterceptor(inProps);
    }
}

