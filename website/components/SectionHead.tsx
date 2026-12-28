import Phrased from "@/components/Phrased";

/**
 * Section heading used across redone pages: a mono section mark and label,
 * a restrained title, and an optional one-paragraph note.
 */
export function SectionHead({
  mark,
  label,
  title,
  body,
}: {
  mark: string;
  label: string;
  title: string;
  body?: string;
}) {
  return (
    <Phrased>
    <div className="mb-8">
      <div className="lab-kicker">
        <span className="text-mist mr-2">{mark}</span>
        {label}
      </div>
      <h2 className="text-[31px] md:text-[36px] leading-[1.25] tracking-[-0.015em] text-ink max-w-[770px] text-balance">
        {title}
      </h2>
      {body && <p className="mt-4 text-[17px] leading-[1.7] text-stone max-w-[670px] text-pretty">{body}</p>}
    </div>
    </Phrased>
  );
}
