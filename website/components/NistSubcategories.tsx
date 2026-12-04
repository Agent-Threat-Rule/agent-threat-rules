import Phrased from "@/components/Phrased";
import { loadNistSubcategoryCounts } from "@/lib/nist-counts";
import { NIST_FUNCTIONS, SUBCATEGORY_LABELS } from "@/lib/nist-labels";

const ROW = "grid grid-cols-[72px_minmax(0,1fr)_56px] md:grid-cols-[88px_104px_minmax(0,1fr)_72px] gap-x-4 gap-y-0.5 items-baseline";

/** How many rules cite each NIST AI RMF subcategory, counted from the rule files at build time. Closed until opened. */
export function NistSubcategories({ zh }: { zh: boolean }) {
  const labels = new Map(SUBCATEGORY_LABELS.map((s) => [s.id, s]));
  const rows = loadNistSubcategoryCounts();
  return (
    <Phrased>
    <details className="group mt-5">
      <summary className="cursor-pointer list-none text-[14px] text-ink underline underline-offset-[6px] decoration-ink/30 hover:decoration-ink w-fit">
        {zh ? `看 ${rows.length} 個子類別各有幾筆對應` : `See the mappings on each of ${rows.length} subcategories`}
      </summary>
      <div className="mt-5 border-t border-ink">
        <div className={`${ROW} py-2 border-b border-fog text-[13px] text-stone`}>
          <span>{zh ? "子類別" : "Subcategory"}</span>
          <span className="hidden md:block">{zh ? "功能" : "Function"}</span>
          <span>{zh ? "內容" : "What it covers"}</span>
          <span className="text-right">{zh ? "對應數" : "Mappings"}</span>
        </div>
        {rows.map((row) => {
          const label = labels.get(row.id);
          return (
            <div key={row.id} className={`${ROW} py-2.5 border-b border-fog`}>
              <span className="font-data text-[13px] text-ink">{row.id}</span>
              <span className="hidden md:block text-[13px] text-stone">{NIST_FUNCTIONS[row.id.slice(0, 2)] ?? ""}</span>
              <span className="text-[14px] leading-[1.6] text-graphite">{label ? (zh ? label.desc_zh : label.desc_en) : ""}</span>
              <span className="font-data text-[13px] text-ink text-right tabular-nums">{row.count}</span>
            </div>
          );
        })}
      </div>
    </details>
    </Phrased>
  );
}
