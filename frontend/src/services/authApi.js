import axios from "axios";
import { getSecurityHeaders } from "../utils/security";
import { recupererJeton, supprimerSession } from "./auth";

const apiAuth = axios.create({
  // Mise à jour de l'URL de secours vers le port 8080
  baseURL: import.meta.env.VITE_AUTH_URL || "http://localhost:8080/api/auth",
  headers: { "Content-Type": "application/json" },
});

apiAuth.interceptors.request.use((config) => {
  const jeton = recupererJeton();
  if (jeton) config.headers.Authorization = `Bearer ${jeton}`;
  return config;
});

apiAuth.interceptors.response.use(
  (reponse) => reponse,
  (erreur) => {
    if (erreur.response?.status === 401) supprimerSession();
    return Promise.reject(erreur);
  },
);

export async function inscrire(nom, email, motDePasse, role) {
  const formData = new URLSearchParams();
  formData.append("name", nom);
  formData.append("email", email);
  formData.append("password", motDePasse);
  formData.append("role", role.toUpperCase()); 

  // On envoie l'inscription (pas besoin de HMAC ici généralement)
  const reponse = await apiAuth.post("/register", formData, { 
    headers: {
      "Content-Type": "application/x-www-form-urlencoded" 
    } 
  });
  return reponse.data;
}

export async function connecter(email, motDePasse) {
  // 1. On récupère les variables de sécurité (comme dans le script Postman)
  const { nonce, timestamp, hmac } = getSecurityHeaders(email, motDePasse);
  
  // 2. On construit le JSON exactement comme dans l'onglet "Body" de Postman
  const body = { 
    email: email, 
    nonce: nonce, 
    timestamp: timestamp, 
    hmac: hmac 
  };
  
  // 3. On envoie au serveur !
  const reponse = await apiAuth.post("/login", body);
  return reponse.data;
}

export async function profilConnecte() {
  // CORRECTION ICI : "/profil" devient "/me"
  const reponse = await apiAuth.get("/me");
  return reponse.data;
}

export async function deconnecter() {
  await apiAuth.post("/logout");
}