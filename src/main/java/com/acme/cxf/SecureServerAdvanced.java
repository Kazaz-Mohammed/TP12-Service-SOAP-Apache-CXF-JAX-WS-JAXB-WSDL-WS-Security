package com.acme.cxf;

import com.acme.cxf.impl.HelloServiceImpl;
import com.acme.cxf.security.CryptoPasswordCallback;
import org.apache.cxf.configuration.jsse.TLSServerParameters;
import org.apache.cxf.configuration.security.ClientAuthentication;
import org.apache.cxf.endpoint.Server;
import org.apache.cxf.jaxws.JaxWsServerFactoryBean;
import org.apache.cxf.transport.http_jetty.JettyHTTPServerEngineFactory;
import org.apache.cxf.ws.security.wss4j.WSS4JInInterceptor;
import org.apache.cxf.ws.security.wss4j.WSS4JOutInterceptor;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.security.KeyStore;
import java.util.HashMap;
import java.util.Map;

/**
 * Serveur SOAP sécurisé avancé avec:
 * - HTTPS (TLS)
 * - WS-Security UsernameToken avec PasswordDigest
 * - Signature numérique des messages
 * - Chiffrement des éléments sensibles
 */
public class SecureServerAdvanced {
    
    private static final int HTTPS_PORT = 8443;
    private static final String KEYSTORE_PASSWORD = "changeit";
    
    public static void main(String[] args) throws Exception {
        // Configuration HTTPS
        configureHTTPS();
        
        // Création du service
        JaxWsServerFactoryBean factory = new JaxWsServerFactoryBean();
        factory.setServiceClass(HelloServiceImpl.class);
        factory.setAddress("https://localhost:" + HTTPS_PORT + "/services/hello-advanced");
        
        // Intercepteurs WS-Security entrants
        factory.getInInterceptors().add(createInInterceptor());
        
        // Intercepteurs WS-Security sortants (signature de la réponse)
        factory.getOutInterceptors().add(createOutInterceptor());
        
        Server server = factory.create();
        
        System.out.println("=================================================");
        System.out.println("Serveur SOAP Sécurisé Avancé démarré!");
        System.out.println("=================================================");
        System.out.println("HTTPS: https://localhost:" + HTTPS_PORT + "/services/hello-advanced");
        System.out.println("WSDL:  https://localhost:" + HTTPS_PORT + "/services/hello-advanced?wsdl");
        System.out.println("");
        System.out.println("Sécurité activée:");
        System.out.println("  - TLS/HTTPS");
        System.out.println("  - UsernameToken avec PasswordDigest");
        System.out.println("  - Signature numérique");
        System.out.println("  - Chiffrement");
        System.out.println("");
        System.out.println("Credentials: student / secret123");
        System.out.println("=================================================");
        System.out.println("Appuyez sur Ctrl+C pour arrêter le serveur...");
    }
    
    /**
     * Configure HTTPS avec TLS pour Jetty
     */
    private static void configureHTTPS() throws Exception {
        // Charger le keystore serveur
        KeyStore keyStore = KeyStore.getInstance("JKS");
        try (InputStream is = SecureServerAdvanced.class.getClassLoader()
                .getResourceAsStream("server-keystore.jks")) {
            keyStore.load(is, KEYSTORE_PASSWORD.toCharArray());
        }
        
        // Charger le truststore serveur
        KeyStore trustStore = KeyStore.getInstance("JKS");
        try (InputStream is = SecureServerAdvanced.class.getClassLoader()
                .getResourceAsStream("server-truststore.jks")) {
            trustStore.load(is, KEYSTORE_PASSWORD.toCharArray());
        }
        
        // Configuration KeyManager
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, KEYSTORE_PASSWORD.toCharArray());
        
        // Configuration TrustManager
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);
        
        // Paramètres TLS
        TLSServerParameters tlsParams = new TLSServerParameters();
        tlsParams.setKeyManagers(kmf.getKeyManagers());
        tlsParams.setTrustManagers(tmf.getTrustManagers());
        
        // Authentification client optionnelle
        ClientAuthentication clientAuth = new ClientAuthentication();
        clientAuth.setWant(false);  // Ne pas exiger l'authentification client par certificat
        clientAuth.setRequired(false);
        tlsParams.setClientAuthentication(clientAuth);
        
        // Appliquer la configuration au moteur Jetty
        JettyHTTPServerEngineFactory factory = new JettyHTTPServerEngineFactory();
        factory.setTLSServerParametersForPort(HTTPS_PORT, tlsParams);
    }
    
    /**
     * Crée l'intercepteur WS-Security pour les requêtes entrantes
     * - Vérifie UsernameToken avec PasswordDigest
     * - Vérifie la signature
     * - Déchiffre les éléments chiffrés
     */
    private static WSS4JInInterceptor createInInterceptor() {
        Map<String, Object> inProps = new HashMap<>();
        
        // Actions à effectuer: UsernameToken + Signature + Déchiffrement
        inProps.put("action", "UsernameToken Signature Encrypt");
        
        // Type de mot de passe: PasswordDigest (haché avec nonce + timestamp)
        inProps.put("passwordType", "PasswordDigest");
        
        // Callback pour valider les credentials
        Map<String, String> passwords = Map.of(
            "student", "secret123",
            "server", "changeit",
            "client", "changeit"
        );
        inProps.put("passwordCallbackRef", new CryptoPasswordCallback(passwords));
        
        // Configuration crypto pour la signature et le chiffrement
        inProps.put("signaturePropFile", "server-crypto.properties");
        inProps.put("decryptionPropFile", "server-crypto.properties");
        
        return new WSS4JInInterceptor(inProps);
    }
    
    /**
     * Crée l'intercepteur WS-Security pour les réponses sortantes
     * - Signe la réponse
     * - Chiffre les éléments sensibles
     */
    private static WSS4JOutInterceptor createOutInterceptor() {
        Map<String, Object> outProps = new HashMap<>();
        
        // Actions à effectuer: Signature + Chiffrement
        outProps.put("action", "Signature Encrypt");
        
        // Alias de la clé pour la signature
        outProps.put("signatureUser", "server");
        
        // Alias de la clé pour le chiffrement (clé publique du destinataire)
        outProps.put("encryptionUser", "client");
        
        // Callback pour accéder aux clés privées
        Map<String, String> passwords = Map.of(
            "server", "changeit",
            "client", "changeit"
        );
        outProps.put("passwordCallbackRef", new CryptoPasswordCallback(passwords));
        
        // Configuration crypto
        outProps.put("signaturePropFile", "server-crypto.properties");
        outProps.put("encryptionPropFile", "server-crypto.properties");
        
        // Parties à signer
        outProps.put("signatureParts", "{Element}{http://schemas.xmlsoap.org/soap/envelope/}Body");
        
        // Parties à chiffrer
        outProps.put("encryptionParts", "{Content}{http://schemas.xmlsoap.org/soap/envelope/}Body");
        
        return new WSS4JOutInterceptor(outProps);
    }
}

