import { ShieldCheck } from "lucide-react";
import ContentPlaceholder from "@/components/ContentPlaceholder";
import ScanForm from "@/components/ScanForm";

export default function Home() {
  return (
    <div className="min-h-full bg-slate-50 font-sans text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <header className="border-b border-slate-200 bg-white/80 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="mx-auto flex max-w-5xl items-center gap-2 px-5 py-4">
          <ShieldCheck aria-hidden="true" className="text-blue-700 dark:text-blue-400" size={27} />
          <span className="text-lg font-bold tracking-tight">PhishGuard</span>
          <span className="ml-auto rounded-full bg-blue-50 px-3 py-1 text-xs font-medium text-blue-800 dark:bg-blue-950 dark:text-blue-200">
            URL safety checker
          </span>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-5 py-10 sm:py-14">
        <section className="mb-8 max-w-2xl">
          <p className="mb-3 text-sm font-semibold uppercase tracking-wider text-blue-700 dark:text-blue-400">
            Check before you click
          </p>
          <h1 className="text-3xl font-bold tracking-tight text-slate-950 dark:text-white sm:text-4xl">
            Is this website safe?
          </h1>
          <p className="mt-3 text-base leading-7 text-slate-600 dark:text-slate-300">
            Paste a URL to check it for common warning signs. PhishGuard only
            reads the URL text; it does not visit the website.
          </p>
        </section>

        <ScanForm />

        <div className="mt-6">
          <ContentPlaceholder />
        </div>
      </main>

      <footer className="mx-auto max-w-5xl px-5 pb-8 text-xs leading-5 text-slate-500 dark:text-slate-400">
        This is an automated estimate based on the URL text only. It is not a guarantee.
      </footer>
    </div>
  );
}
