package com.acme.cxf.security;

import org.apache.wss4j.common.ext.WSPasswordCallback;

import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.UnsupportedCallbackException;
import java.io.IOException;
import java.util.Map;

/**
 * Callback handler pour WS-Security avec support de:
 * - UsernameToken (PasswordDigest)
 * - Signature (accès aux clés privées)
 * - Chiffrement (accès aux clés)
 */
public class CryptoPasswordCallback implements CallbackHandler {
    
    private final Map<String, String> passwords;
    
    public CryptoPasswordCallback(Map<String, String> passwords) {
        this.passwords = passwords;
    }
    
    @Override
    public void handle(Callback[] callbacks) throws IOException, UnsupportedCallbackException {
        for (Callback callback : callbacks) {
            if (callback instanceof WSPasswordCallback pc) {
                String identifier = pc.getIdentifier();
                
                // Récupère le mot de passe pour l'utilisateur ou l'alias de clé
                String password = passwords.get(identifier);
                if (password != null) {
                    pc.setPassword(password);
                } else {
                    // Mot de passe par défaut pour les keystores
                    pc.setPassword("changeit");
                }
            }
        }
    }
}

