import { OgAuthProvider, SignedIn, SignedOut, SignIn, SignUp, UserButton, UserProfile, useSession } from "@og-auth/react";
import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";

const issuer = import.meta.env.VITE_OGAUTH_ISSUER ?? "http://localhost:8080";
const appId = import.meta.env.VITE_OGAUTH_APP_ID ?? "";
const api = import.meta.env.VITE_API_URL ?? "http://localhost:8090";

interface Order {
  id: string;
  item: string;
  total: string;
}

/** Calls the Go API with the access token; the SDK refreshes it as needed. */
function Orders() {
  const { fetch } = useSession();
  const [orders, setOrders] = useState<Order[] | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    let cancelled = false;
    fetch(`${api}/api/orders`)
      .then(async (res) => {
        if (!res.ok) throw new Error(res.status === 401 ? "Your session has ended. Sign in again." : `The API answered ${res.status}.`);
        return ((await res.json()) as { orders: Order[] }).orders;
      })
      .then((o) => !cancelled && setOrders(o))
      .catch((err: unknown) => !cancelled && setError(err instanceof Error ? err.message : "Request failed."));
    return () => {
      cancelled = true;
    };
  }, [fetch]);

  if (error) return <p role="alert">{error}</p>;
  if (!orders) return <p>Loading your orders…</p>;
  return (
    <section aria-labelledby="orders">
      <h2 id="orders">Your orders</h2>
      <ul>
        {orders.map((o) => (
          <li key={o.id}>
            {o.item} — {o.total}
          </li>
        ))}
      </ul>
    </section>
  );
}

function App() {
  const [mode, setMode] = useState<"signin" | "signup">("signin");
  const [account, setAccount] = useState(false);
  return (
    <div style={{ maxWidth: 720, margin: "0 auto", padding: "24px 16px" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 24 }}>
        <h1 style={{ fontSize: 20, margin: 0 }}>Acme Shop</h1>
        <UserButton onManageAccount={() => setAccount(true)} onSignedOut={() => setAccount(false)} />
      </header>
      <SignedIn>
        {account ? (
          <>
            <p>
              <button type="button" onClick={() => setAccount(false)}>
                Back to your orders
              </button>
            </p>
            <UserProfile />
          </>
        ) : (
          <Orders />
        )}
      </SignedIn>
      <SignedOut>
        {mode === "signin" ? <SignIn /> : <SignUp />}
        <p>
          <button type="button" onClick={() => setMode(mode === "signin" ? "signup" : "signin")}>
            {mode === "signin" ? "Need an account? Sign up" : "Have an account? Sign in"}
          </button>
        </p>
      </SignedOut>
    </div>
  );
}

const root = document.getElementById("root");
if (!root) throw new Error("#root missing");
createRoot(root).render(
  <StrictMode>
    <OgAuthProvider issuer={issuer} appId={appId}>
      <App />
    </OgAuthProvider>
  </StrictMode>,
);
