// GitHub sign-in through Supabase Auth (OAuth + PKCE) and Supabase REST calls,
// with plain fetch: no third-party library. Only the publishable key and the
// signed-in user's own token are ever used in the browser.

import { SUPABASE } from "./supabase-config.js?v=20261204c";

const SESSION_KEY = "tik.session";
const VERIFIER_KEY = "tik.pkce";
const RETURN_KEY = "tik.returnTo";

export const authEnabled = () => !!(SUPABASE.url && SUPABASE.key) && [SUPABASE.host, "localhost", "127.0.0.1"].includes(location.hostname);
const siteBase = () => location.origin + location.pathname;  // the exact URL on the Supabase redirect allow list

const store = {
  get(k, where = localStorage) { try { return JSON.parse(where.getItem(k)); } catch { return null; } },
  set(k, v, where = localStorage) { try { where.setItem(k, JSON.stringify(v)); } catch { /* storage blocked */ } },
  del(k, where = localStorage) { try { where.removeItem(k); } catch { /* ignore */ } },
};

const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

let session = null;
const listeners = new Set();
export const onAuthChange = (fn) => listeners.add(fn);
const emit = () => listeners.forEach((fn) => { try { fn(currentUser()); } catch { /* ignore */ } });

function userFrom(u) {
  if (!u) return null;
  const gh = (u.identities || []).find((i) => i.provider === "github");
  const d = (gh && gh.identity_data) || {};
  return { id: u.id, login: d.user_name || d.preferred_username || (u.user_metadata || {}).user_name || "", email: u.email || "" };
}
export const currentUser = () => (session ? session.user : null);

function saveSession(tok) {
  const now = Math.floor(Date.now() / 1000);
  session = {
    access_token: tok.access_token, refresh_token: tok.refresh_token,
    expires_at: tok.expires_at || now + (tok.expires_in || 3600),
    user: userFrom(tok.user) || (session && session.user),
  };
  store.set(SESSION_KEY, session);
}
function clearSession() { session = null; store.del(SESSION_KEY); }

async function authFetch(path, body) {
  const r = await fetch(`${SUPABASE.url}/auth/v1/${path}`, {
    method: "POST", headers: { apikey: SUPABASE.key, "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error_description || j.msg || j.message || `Sign-in error (HTTP ${r.status})`);
  return j;
}

export async function signIn() {
  if (!authEnabled()) return;
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  store.set(VERIFIER_KEY, verifier, sessionStorage);
  store.set(RETURN_KEY, location.hash || "#/", sessionStorage);
  const q = new URLSearchParams({ provider: "github", redirect_to: siteBase(), code_challenge: challenge, code_challenge_method: "s256" });
  location.assign(`${SUPABASE.url}/auth/v1/authorize?${q}`);
}

async function refresh() {
  if (!session || !session.refresh_token) throw new Error("Not signed in");
  try {
    saveSession(await authFetch("token?grant_type=refresh_token", { refresh_token: session.refresh_token }));
  } catch (e) { clearSession(); emit(); throw e; }
}

// Called once on page load: finishes a sign-in redirect, or restores a saved session.
export async function initAuth() {
  if (!authEnabled()) return null;
  const url = new URL(location.href);
  const code = url.searchParams.get("code");
  const err = url.searchParams.get("error_description") || new URLSearchParams(location.hash.slice(1)).get("error_description");
  if (code || err) {
    const back = store.get(RETURN_KEY, sessionStorage) || "#/";
    history.replaceState(null, "", siteBase() + (back.startsWith("#") ? back : "#/"));
    if (err) throw new Error(err);
    const verifier = store.get(VERIFIER_KEY, sessionStorage);
    store.del(VERIFIER_KEY, sessionStorage);
    if (!verifier) throw new Error("Sign-in started in another tab or expired. Please try again.");
    saveSession(await authFetch("token?grant_type=pkce", { auth_code: code, code_verifier: verifier }));
    emit();
    return currentUser();
  }
  session = store.get(SESSION_KEY);
  if (session && session.expires_at - 60 < Date.now() / 1000) {
    try { await refresh(); } catch { return null; }
  }
  return currentUser();
}

export async function signOut() {
  if (session) {
    try {
      await fetch(`${SUPABASE.url}/auth/v1/logout?scope=local`, {
        method: "POST", headers: { apikey: SUPABASE.key, Authorization: `Bearer ${session.access_token}` },
      });
    } catch { /* clear locally anyway */ }
  }
  clearSession();
  emit();
}

async function token() {
  if (!session) throw new Error("Sign in first.");
  if (session.expires_at - 60 < Date.now() / 1000) await refresh();
  return session.access_token;
}

// REST (PostgREST) call as the signed-in user. Row-level security decides what comes back.
export async function api(path, { method = "GET", body } = {}) {
  const call = async () => fetch(`${SUPABASE.url}/rest/v1/${path}`, {
    method,
    headers: { apikey: SUPABASE.key, Authorization: `Bearer ${await token()}`, "Content-Type": "application/json",
      Accept: "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let r = await call();
  if (r.status === 401 && session) { await refresh(); r = await call(); }
  const text = await r.text();
  const j = text ? JSON.parse(text) : null;
  if (!r.ok) throw new Error((j && (j.message || j.hint)) || `Request failed (HTTP ${r.status})`);
  return j;
}
export const rpc = (fn, args = {}) => api(`rpc/${fn}`, { method: "POST", body: args });
