"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import { FORM, LAB_CONTACT, REVIEW_DRAFTS, REVIEW_ISSUE_FORM, type B } from "@/lib/lab";
import { EMPTY_REQUEST, LIMITS, reviewBody, reviewMailto, validateReviewRequest, type DraftKey, type ReviewField, type ReviewRequest } from "@/lib/lab-review";

const INPUT = "block w-full border border-fog bg-white px-3 py-2.5 text-[15px] leading-[1.5] text-ink placeholder:text-mist focus:border-ink focus:outline-none aria-[invalid=true]:border-critical";
const LABEL = "block text-[13px] text-stone mb-1.5";
const ERROR = "mt-1.5 text-[13px] text-critical";
const SOLID = "inline-flex items-center bg-ink text-paper px-5 py-2.5 text-[14px] hover:bg-black transition-colors";
const QUIET_LINK = "text-[13.5px] text-ink underline underline-offset-4 decoration-ink/30 hover:decoration-ink";

type CopyState = "idle" | "copied" | "failed";

function Field({ id, label, error, children }: { id: string; label: string; error?: string; children: ReactNode }) {
  return (
    <div>
      <label htmlFor={id} className={LABEL}>{label}</label>
      {children}
      {error && <p id={`${id}-error`} className={ERROR}>{error}</p>}
    </div>
  );
}

/** Shown after sending: the application as text, in case no mail program opened. */
function Sent({ zh, text, onEdit }: { zh: boolean; text: string; onEdit: () => void }) {
  const pick = (b: B) => (zh ? b.zh : b.en);
  const [copy, setCopy] = useState<CopyState>("idle");
  const copyText = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopy("copied");
    } catch {
      // Clipboard access can be refused; the text stays selectable below.
      setCopy("failed");
    }
  };
  return (
    <div role="status">
      <h3 className="font-title text-[24px] leading-snug text-ink">{pick(FORM.sentTitle)}</h3>
      <p className="mt-2 text-[14.5px] leading-[1.7] text-graphite">
        {pick(FORM.sentBody)} <span className="font-data text-[13px] text-ink select-all">{LAB_CONTACT}</span>
        {zh ? "。" : "."}
      </p>
      <pre className="mt-4 max-h-[260px] overflow-auto border border-fog bg-white px-4 py-3 font-data text-[12px] leading-[1.7] text-graphite whitespace-pre-wrap select-all">{text}</pre>
      <div className="mt-4 flex flex-wrap items-center gap-x-6 gap-y-2">
        <button type="button" onClick={copyText} className={SOLID}>{pick(copy === "copied" ? FORM.copied : FORM.copy)}</button>
        <button type="button" onClick={onEdit} className={QUIET_LINK}>{pick(FORM.edit)}</button>
        {copy === "failed" && <span className="text-[13px] text-critical">{pick(FORM.copyFailed)}</span>}
      </div>
    </div>
  );
}

/**
 * The application to review a method draft. There is no server behind this
 * site, so sending opens the visitor's own mail program with the application
 * filled in, and the same text is shown for anyone whose mail program did not
 * open. A public GitHub form is offered beside it.
 */
export function ReviewRequestForm({ locale }: { locale: string }) {
  const zh = locale === "zh";
  const pick = (b: B) => (zh ? b.zh : b.en);
  const [request, setRequest] = useState<ReviewRequest>(EMPTY_REQUEST);
  const [missing, setMissing] = useState<ReadonlyArray<ReviewField>>([]);
  const [sentText, setSentText] = useState<string | null>(null);

  const set = (patch: Partial<ReviewRequest>) => setRequest((current) => ({ ...current, ...patch }));
  const toggleDraft = (key: DraftKey) =>
    set({ drafts: request.drafts.includes(key) ? request.drafts.filter((k) => k !== key) : [...request.drafts, key] });
  const errorFor = (field: ReviewField) => (missing.includes(field) ? pick(FORM.errors[field]) : undefined);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const stillMissing = validateReviewRequest(request);
    setMissing(stillMissing);
    if (stillMissing.length > 0) return;
    setSentText(reviewBody(request, locale));
    window.location.href = reviewMailto(LAB_CONTACT, request, locale);
  };

  if (sentText !== null) return <Sent zh={zh} text={sentText} onEdit={() => setSentText(null)} />;

  return (
    <form onSubmit={submit} noValidate className="space-y-5">
      <fieldset>
        <legend className={LABEL}>{pick(FORM.drafts)}</legend>
        <div className="grid sm:grid-cols-2 gap-2" aria-describedby={errorFor("drafts") ? "lab-drafts-error" : undefined}>
          {REVIEW_DRAFTS.map((draft) => (
            <label key={draft.key} className="flex items-center gap-3 border border-fog bg-white px-3 py-2.5 text-[14.5px] leading-snug text-ink cursor-pointer hover:border-ink">
              <input type="checkbox" className="w-4 h-4 accent-[var(--ink)]" checked={request.drafts.includes(draft.key)} onChange={() => toggleDraft(draft.key)} />
              {pick(draft.title)}
            </label>
          ))}
        </div>
        {errorFor("drafts") && <p id="lab-drafts-error" className={ERROR}>{errorFor("drafts")}</p>}
      </fieldset>

      <div className="grid sm:grid-cols-2 gap-5">
        <Field id="lab-name" label={pick(FORM.name)} error={errorFor("name")}>
          <input id="lab-name" className={INPUT} value={request.name} maxLength={LIMITS.name} autoComplete="name" aria-invalid={missing.includes("name")} aria-describedby={errorFor("name") ? "lab-name-error" : undefined} onChange={(e) => set({ name: e.target.value })} />
        </Field>
        <Field id="lab-email" label={pick(FORM.email)} error={errorFor("email")}>
          <input id="lab-email" type="email" className={INPUT} value={request.email} maxLength={LIMITS.email} autoComplete="email" aria-invalid={missing.includes("email")} aria-describedby={errorFor("email") ? "lab-email-error" : undefined} onChange={(e) => set({ email: e.target.value })} />
        </Field>
      </div>

      <Field id="lab-organisation" label={pick(FORM.organisation)}>
        <input id="lab-organisation" className={INPUT} value={request.organisation} maxLength={LIMITS.organisation} autoComplete="organization" onChange={(e) => set({ organisation: e.target.value })} />
      </Field>

      <Field id="lab-expertise" label={pick(FORM.expertise)} error={errorFor("expertise")}>
        <textarea id="lab-expertise" rows={3} className={`${INPUT} resize-y`} value={request.expertise} maxLength={LIMITS.expertise} aria-invalid={missing.includes("expertise")} aria-describedby={errorFor("expertise") ? "lab-expertise-error" : undefined} onChange={(e) => set({ expertise: e.target.value })} />
      </Field>

      <div>
        <label className="flex items-start gap-3 text-[14px] leading-[1.6] text-ink cursor-pointer">
          <input type="checkbox" className="mt-1 w-4 h-4 shrink-0 accent-[var(--ink)]" checked={request.consent} aria-invalid={missing.includes("consent")} onChange={(e) => set({ consent: e.target.checked })} />
          {pick(FORM.consent)}
        </label>
        {errorFor("consent") && <p className={ERROR}>{errorFor("consent")}</p>}
      </div>

      <div className="flex flex-wrap items-center gap-x-6 gap-y-3 pt-1">
        <button type="submit" className={SOLID}>{pick(FORM.submit)}</button>
        <a href={REVIEW_ISSUE_FORM} className={QUIET_LINK} target="_blank" rel="noopener noreferrer">{pick(FORM.github)}</a>
      </div>

    </form>
  );
}
