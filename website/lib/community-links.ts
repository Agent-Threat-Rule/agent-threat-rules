/* The ways into the community, in one place, so the community page, the join
 * page and the Lab page never point at different forms. */

const REPO = "https://github.com/Agent-Threat-Rule/agent-threat-rules";

/** The intake form. Its last page gives the Slack invite, so the invite itself never sits on the website. */
export const SLACK_INTAKE_FORM = "https://docs.google.com/forms/d/e/1FAIpQLSf0d79L454ty09EFfWEec997rnj5DFwhL4xAanbouujM_IXIg/viewform";
/** Public application to become a maintainer. */
export const MAINTAINER_APPLICATION = `${REPO}/issues/new?template=maintainer-application.yml`;
