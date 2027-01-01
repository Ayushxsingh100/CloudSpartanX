/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "export",
  trailingSlash: false,
  agentRules: false, // do not write files for coding agents into this folder
  // One build worker for every processor needs more memory than a small computer has.
  experimental: { cpus: 4 },
};

export default nextConfig;
