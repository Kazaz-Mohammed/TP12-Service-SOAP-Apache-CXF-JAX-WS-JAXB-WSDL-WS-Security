@echo off
REM Script pour générer les keystores pour HTTPS et WS-Security
REM Exécuter ce script depuis le répertoire src/main/resources

echo Génération du keystore serveur...
keytool -genkeypair -alias server -keyalg RSA -keysize 2048 -validity 365 ^
    -keystore server-keystore.jks -storepass changeit -keypass changeit ^
    -dname "CN=localhost, OU=Development, O=ACME, L=Paris, ST=IDF, C=FR"

echo Génération du keystore client...
keytool -genkeypair -alias client -keyalg RSA -keysize 2048 -validity 365 ^
    -keystore client-keystore.jks -storepass changeit -keypass changeit ^
    -dname "CN=Client, OU=Development, O=ACME, L=Paris, ST=IDF, C=FR"

echo Export du certificat serveur...
keytool -exportcert -alias server -keystore server-keystore.jks -storepass changeit ^
    -file server.cer

echo Export du certificat client...
keytool -exportcert -alias client -keystore client-keystore.jks -storepass changeit ^
    -file client.cer

echo Import du certificat serveur dans le truststore client...
keytool -importcert -alias server -keystore client-truststore.jks -storepass changeit ^
    -file server.cer -noprompt

echo Import du certificat client dans le truststore serveur...
keytool -importcert -alias client -keystore server-truststore.jks -storepass changeit ^
    -file client.cer -noprompt

echo Nettoyage des fichiers temporaires...
del server.cer
del client.cer

echo Keystores générés avec succès!
echo - server-keystore.jks (clé privée serveur)
echo - server-truststore.jks (certificat client de confiance)
echo - client-keystore.jks (clé privée client)
echo - client-truststore.jks (certificat serveur de confiance)

