const express = require('express');
const crypto = require('crypto');
const cors = require('cors');

const app = express();
app.use(express.json());
app.use(cors()); // Permite que el frontend se comunique con el servidor

// --- PASO 1: Generar par de llaves RSA al iniciar el servidor ---
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

// --- Endpoint: Entregar la llave pública ---
app.get('/api/public-key', (req, res) => {
    res.json({ publicKey });
});

// --- Endpoint: Recibir y Descifrar el Mensaje ---
app.post('/api/secure-message', (req, res) => {
    try {
        const { encryptedData, encryptedKey, iv } = req.body;

        // A. Descifrar la clave AES usando la llave Privada RSA del servidor
        // Es CRUCIAL que el oaepHash sea 'sha256' para coincidir con el navegador
        const decryptedAesKey = crypto.privateDecrypt(
            {
                key: privateKey,
                padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: "sha256", 
            },
            Buffer.from(encryptedKey, 'base64')
        );

        // B. Descifrar el mensaje usando la clave AES recuperada y el IV
        const decipher = crypto.createDecipheriv(
            'aes-256-cbc',
            decryptedAesKey,
            Buffer.from(iv, 'base64')
        );

        let decryptedMessage = decipher.update(encryptedData, 'base64', 'utf8');
        decryptedMessage += decipher.final('utf8');

        // --- EVIDENCIA PARA TU PRÁCTICA ---
        console.log("\n========================================");
        console.log("🔒 ¡Paquete Cifrado Recibido!");
        console.log("🔑 Clave AES descifrada (hex):", decryptedAesKey.toString('hex').substring(0, 16) + "...");
        console.log("🔓 Mensaje Original:", decryptedMessage);
        console.log("========================================\n");

        res.json({ status: "success", message: "Mensaje descifrado correctamente" });

    } catch (error) {
        console.error("❌ Error en el proceso de descifrado:", error.message);
        res.status(500).json({ status: "error", error: error.message });
    }
});

const PORT = 3000;
app.listen(PORT, () => {
    console.log(`🚀 Servidor API escuchando en http://localhost:${PORT}`);
    console.log(`📋 Esperando mensajes cifrados del frontend...`);
});