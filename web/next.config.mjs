/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "export",
  trailingSlash: false,
  agentRules: false, // do not write files for coding agents into this folder
};

export default nextConfig;
