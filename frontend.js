/**
 * Función para limpiar e importar la llave pública RSA del servidor
 */
async function importPublicKey(pem) {
    try {
        // 1. Limpieza profunda: Eliminamos cabeceras, pies, saltos de línea y espacios
        const pemContents = pem
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replace(/\s+/g, ''); // Elimina \n, \r y espacios

        // 2. Convertir la cadena Base64 limpia a un buffer binario
        const binaryDerString = window.atob(pemContents);
        const binaryDer = new Uint8Array(binaryDerString.length);
        for (let i = 0; i < binaryDerString.length; i++) {
            binaryDer[i] = binaryDerString.charCodeAt(i);
        }

        // 3. Importar la llave para usarla con RSA-OAEP
        return await window.crypto.subtle.importKey(
            "spki",
            binaryDer.buffer,
            { name: "RSA-OAEP", hash: "SHA-256" },
            true,
            ["encrypt"]
        );
    } catch (error) {
        console.error("Error al importar la llave pública:", error);
        throw new Error("No se pudo procesar la llave pública del servidor.");
    }
}

/**
 * Función principal que realiza el cifrado híbrido y envía los datos
 */
async function sendSecureMessage() {
    const messageInput = document.getElementById('message');
    const msg = messageInput.value;

    if (!msg) {
        alert("Por favor, escribe un mensaje primero.");
        return;
    }

    try {
        // PASO 1: Obtener la llave pública del servidor
        const response = await fetch('http://localhost:3000/api/public-key');
        const { publicKey: pemKey } = await response.json();
        const rsaPublicKey = await importPublicKey(pemKey);

        // PASO 2: Generar una clave simétrica AES-256 y un IV (Vector de Inicialización)
        // Esta clave es única para esta sesión de envío.
        const aesKey = await window.crypto.subtle.generateKey(
            { name: "AES-CBC", length: 256 },
            true,
            ["encrypt"]
        );
        const iv = window.crypto.getRandomValues(new Uint8Array(16));

        // PASO 3: Cifrar el mensaje (texto) usando AES
        const encodedMsg = new TextEncoder().encode(msg);
        const encryptedDataBuffer = await window.crypto.subtle.encrypt(
            { name: "AES-CBC", iv: iv },
            aesKey,
            encodedMsg
        );

        // PASO 4: Cifrar la clave AES usando la llave RSA del servidor
        // Primero exportamos la clave AES a formato "raw" para poder cifrarla
        const exportedAesKey = await window.crypto.subtle.exportKey("raw", aesKey);
        const encryptedKeyBuffer = await window.crypto.subtle.encrypt(
            { name: "RSA-OAEP" },
            rsaPublicKey,
            exportedAesKey
        );

        // PASO 5: Preparar el paquete (Payload) y enviarlo al servidor
        // Convertimos los buffers binarios a Base64 para que viajen como texto en JSON
        const payload = {
            encryptedData: btoa(String.fromCharCode(...new Uint8Array(encryptedDataBuffer))),
            encryptedKey: btoa(String.fromCharCode(...new Uint8Array(encryptedKeyBuffer))),
            iv: btoa(String.fromCharCode(...iv))
        };

        const result = await fetch('http://localhost:3000/api/secure-message', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (result.ok) {
            alert("🔒 ¡Mensaje cifrado y enviado con éxito!");
            console.log("Payload enviado:", payload);
        } else {
            throw new Error("El servidor respondió con un error.");
        }

    } catch (error) {
        console.error("Error en el proceso de cifrado/envío:", error);
        alert("Ocurrió un error. Revisa la consola para más detalles.");
    }
}