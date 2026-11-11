import Link from "next/link";

export default function Home() {
  return (
    <main>
      <h1>Acme Notes</h1>
      <p>
        A public page. Your <Link href="/account">account</Link> needs you to sign in.
      </p>
    </main>
  );
}
