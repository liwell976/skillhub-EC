import CryptoJS from 'crypto-js';

/**
 * Génère les paramètres HMAC pour le login.
 * @param {string} email - L'email de l'utilisateur
 * @param {string} password - Le mot de passe en clair (utilisé comme clé HMAC)
 * @returns {{ nonce, timestamp, hmac }}
 */
export const getSecurityHeaders = (email, password) => {
    const timestamp = Math.floor(Date.now() / 1000);
    const nonce = 'front_' + Math.random().toString(36).substr(2, 9);

    // ✅ Format identique au backend : email:nonce:timestamp
    const message = `${email}:${nonce}:${timestamp}`;

    // ✅ La clé HMAC c'est le mot de passe de l'utilisateur
    const hmac = CryptoJS.HmacSHA256(message, password).toString(CryptoJS.enc.Hex);

    return { nonce, timestamp, hmac };
};


/**
 * Appel login complet.
 * @param {string} email
 * @param {string} password
 * @returns {Promise<{ accessToken, expiresAt, role }>}
 */
export const login = async (email, password) => {
    const { nonce, timestamp, hmac } = getSecurityHeaders(email, password);

    const response = await fetch('http://localhost:8080/api/auth/login', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        },
        body: JSON.stringify({ email, nonce, timestamp, hmac })
    });

    if (!response.ok) {
        const error = await response.json();
        throw new Error(error.message || 'Erreur de connexion');
    }

    return response.json(); // { accessToken, expiresAt, role }
};