import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { LAB_CONTACT, LAB_JOIN, type B } from "@/lib/lab";

const READ_ON = "inline-flex items-center gap-2 text-[15px] text-blue border-b border-current pb-0.5 hover:text-blue-hover";

/**
 * How to apply to the Lab while its conditions are still being set: by email,
 * with who you are and what you want to work on. No conditions are listed,
 * because none is settled yet.
 */
export function JoinLab({ locale }: { locale: string }) {
  const zh = locale === "zh";
  const pick = (b: B) => (zh ? b.zh : b.en);
  return (
    <Phrased>
    <div className="max-w-[660px] border-t border-ink pt-5">
      <div className="text-[13px] text-stone">{pick(LAB_JOIN.howTitle)}</div>
      <p className="mt-3 text-[16px] leading-[1.7] text-ink">{pick(LAB_JOIN.how)}</p>
      <div className="mt-5">
        <a href={`mailto:${LAB_CONTACT}?subject=${encodeURIComponent("ATR Lab: application to join")}`} className={READ_ON}>{pick(LAB_JOIN.apply)}<Sign name="diple" size={11} /></a>
      </div>
    </div>
    </Phrased>
  );
}
