import Link from "next/link";

export function SiteHeader() {
  return (
    <header className="site-header">
      <div className="container header-inner">
        <Link href="/" className="brand">
          CloudSpartanX
        </Link>
        <nav aria-label="Main navigation" className="nav-links">
          <Link href="/">Demo</Link>
          <Link href="/runs">Runs</Link>
          <Link href="/dashboard">Dashboard</Link>
          <Link href="/login">Sign in</Link>
        </nav>
      </div>
    </header>
  );
}
