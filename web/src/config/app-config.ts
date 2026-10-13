import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "NEMESIS",
  version: packageJson.version,
  copyright: `© ${currentYear}, NEMESIS.`,
  meta: {
    title: "NEMESIS — 逆向工程驱动的漏洞挖掘平台",
    description:
      "LLM 多 agent 驱动的渗透与逆向漏洞挖掘平台：内置 REA 逆向能力，既能自主渗透，也能对交付产物（二进制/安装包/固件/脚本）做静态与运行期逆向。",
  },
};
