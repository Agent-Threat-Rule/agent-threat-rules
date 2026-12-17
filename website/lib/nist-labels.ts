/** Plain-language labels for NIST AI RMF subcategories, used wherever the site lists them. */
export interface NistSubcategory {
  id: string;
  function: "GV" | "MP" | "MS" | "MG";
  fn_label_zh: string;
  fn_label_en: string;
  desc_zh: string;
  desc_en: string;
}

// Plain-language labels for the subcategories ATR rules cite. Counts are read
// from the rule files; a subcategory without a label here shows its ID only.
export const SUBCATEGORY_LABELS: ReadonlyArray<NistSubcategory> = [
  { id: "MG.2.3", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "發現未知風險時的應變與復原", desc_en: "Respond to and recover from a previously unknown risk" },
  { id: "MG.2.4", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "取代、脫離或停用系統的機制", desc_en: "Supersede, disengage or deactivate the system" },
  { id: "MG.1.3", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "高優先風險的回應計畫", desc_en: "Planned responses to high-priority risks" },
  { id: "MS.2.7", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "安全與韌性評估", desc_en: "Security / resilience evaluation" },
  { id: "MP.5.1", function: "MP", fn_label_zh: "MAP", fn_label_en: "MAP", desc_zh: "風險特徵化與追蹤", desc_en: "Risk characterization & tracking" },
  { id: "MS.2.6", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "持續性評估", desc_en: "Continuous evaluation" },
  { id: "GV.6.1", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "第三方與供應鏈治理", desc_en: "Third-party / supply chain governance" },
  { id: "MS.2.10", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "隱私風險評估", desc_en: "Privacy risk assessment" },
  { id: "MG.3.2", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "預訓練模型監控", desc_en: "Pre-trained model monitoring" },
  { id: "MG.4.1", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "部署後監控", desc_en: "Post-deployment monitoring" },
  { id: "MG.3.1", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "第三方風險管理", desc_en: "Third-party risk management" },
  { id: "MS.2.5", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "系統韌性評估", desc_en: "Robustness evaluation" },
  { id: "GV.1.2", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "把可信賴 AI 的特性納入組織政策", desc_en: "Trustworthy-AI characteristics built into policy" },
  { id: "GV.2.1", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "角色、責任與溝通管道寫清楚", desc_en: "Roles, responsibilities and lines of communication documented" },
  { id: "GV.1.1", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "法規與法律框架對應", desc_en: "Legal / regulatory framework" },
  { id: "MS.1.1", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "評估指標", desc_en: "Evaluation metrics" },
  { id: "MP.3.3", function: "MP", fn_label_zh: "MAP", fn_label_en: "MAP", desc_zh: "系統能力文件化", desc_en: "Capabilities documented" },
  { id: "MG.4.2", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "持續性改善機制", desc_en: "Continuous improvement" },
  { id: "GV.6.2", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "第三方應變預案", desc_en: "Third-party contingency" },
  // Wording from data/compliance-frameworks/nist_ai_rmf.json.
  { id: "GV.3.2", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "政策區分人機協作裡的各個角色", desc_en: "Policies differentiate roles for human-AI configurations" },
  { id: "GV.4.1", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "政策鼓勵批判思考和安全優先的心態", desc_en: "Policies foster critical thinking and safety-first mindset" },
  { id: "GV.4.2", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "團隊記錄並溝通風險與影響", desc_en: "Teams document and communicate risks and impacts" },
  { id: "MG.2.2", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "維持已部署系統價值的機制", desc_en: "Mechanisms sustain value of deployed systems" },
  { id: "MG.4.3", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "事件通報，追蹤流程寫成文件", desc_en: "Incidents communicated and tracking processes documented" },
  { id: "MP.2.2", function: "MP", fn_label_zh: "MAP", fn_label_en: "MAP", desc_zh: "系統知識的限制與人為監督寫成文件", desc_en: "System knowledge limits and human oversight documented" },
  { id: "MP.2.3", function: "MP", fn_label_zh: "MAP", fn_label_en: "MAP", desc_zh: "科學嚴謹性與 TEVV 的考量", desc_en: "Scientific integrity and TEVV considerations identified" },
  { id: "MP.3.4", function: "MP", fn_label_zh: "MAP", fn_label_en: "MAP", desc_zh: "操作者與實務人員的熟練度流程", desc_en: "Operator and practitioner proficiency processes defined" },
  { id: "MS.4.1", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "量測方法對應到部署情境", desc_en: "Measurement approaches connected to deployment contexts" },
];

/** The four functions of the framework, by the prefix of a subcategory ID. */
export const NIST_FUNCTIONS: Readonly<Record<string, string>> = { GV: "GOVERN", MP: "MAP", MS: "MEASURE", MG: "MANAGE" };
