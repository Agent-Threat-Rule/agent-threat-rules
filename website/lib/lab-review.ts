/* The application to review a method draft: what it holds, when it is
 * complete, and the email it becomes. Pure functions, no DOM, so the form
 * component stays a thin layer over them.
 *
 * The body is written as "Key: value" lines with fixed English keys. A person
 * reads it today; the same lines can be parsed by a program later without a
 * change to the form. */

import { REVIEW_DRAFTS, type ReviewDraft } from "@/lib/lab";

export type DraftKey = ReviewDraft["key"];

export interface ReviewRequest {
  drafts: ReadonlyArray<DraftKey>;
  name: string;
  email: string;
  organisation: string;
  expertise: string;
  consent: boolean;
}

export type ReviewField = "drafts" | "name" | "email" | "expertise" | "consent";

export const EMPTY_REQUEST: ReviewRequest = { drafts: [], name: "", email: "", organisation: "", expertise: "", consent: false };

/** Longest value each field accepts. A mail link has to stay short enough for every mail program. */
export const LIMITS = { name: 120, email: 254, organisation: 160, expertise: 600 } as const;

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** One line, trimmed, without control characters: nothing typed can add a line to the email. */
function oneLine(value: string, max: number): string {
  return value.replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, max);
}

function paragraph(value: string, max: number): string {
  return value.replace(/[\u0000-\u0008\u000b-\u001f\u007f]+/g, " ").trim().slice(0, max);
}

/** The request as it will be sent: trimmed, bounded, with only known drafts. */
export function cleanReviewRequest(request: ReviewRequest): ReviewRequest {
  return {
    drafts: REVIEW_DRAFTS.map((d) => d.key).filter((key) => request.drafts.includes(key)),
    name: oneLine(request.name, LIMITS.name),
    email: oneLine(request.email, LIMITS.email),
    organisation: oneLine(request.organisation, LIMITS.organisation),
    expertise: paragraph(request.expertise, LIMITS.expertise),
    consent: request.consent === true,
  };
}

/** Fields that still stop the request from being sent, in form order. */
export function validateReviewRequest(request: ReviewRequest): ReadonlyArray<ReviewField> {
  const r = cleanReviewRequest(request);
  const missing: ReviewField[] = [];
  if (r.drafts.length === 0) missing.push("drafts");
  if (r.name === "") missing.push("name");
  if (!EMAIL.test(r.email)) missing.push("email");
  if (r.expertise === "") missing.push("expertise");
  if (!r.consent) missing.push("consent");
  return missing;
}

function draftNames(request: ReviewRequest): ReadonlyArray<string> {
  return REVIEW_DRAFTS.filter((d) => request.drafts.includes(d.key)).map((d) => d.name);
}

export function reviewSubject(request: ReviewRequest): string {
  const r = cleanReviewRequest(request);
  return `[ATR Lab review] ${draftNames(r).join(" + ")} - ${r.name}`;
}

export function reviewBody(request: ReviewRequest, locale: string): string {
  const r = cleanReviewRequest(request);
  return [
    "ATR Lab review request",
    "",
    `Drafts: ${draftNames(r).join("; ")}`,
    `Name: ${r.name}`,
    `Email: ${r.email}`,
    `Organisation and role: ${r.organisation || "-"}`,
    "Expertise and focus:",
    r.expertise,
    "",
    `Consent to handle this application: ${r.consent ? "yes" : "no"}`,
    `Page language: ${locale}`,
  ].join("\n");
}

/** A mail link that opens the visitor's own mail program with the request filled in. */
export function reviewMailto(contact: string, request: ReviewRequest, locale: string): string {
  const body = reviewBody(request, locale).replace(/\n/g, "\r\n");
  return `mailto:${contact}?subject=${encodeURIComponent(reviewSubject(request))}&body=${encodeURIComponent(body)}`;
}
