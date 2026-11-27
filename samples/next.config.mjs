/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  output: 'standalone',
  typescript: {
    ignoreBuildErrors: true,
  },
  eslint: {
    ignoreDuringBuilds: true,
  },
  images: {
    remotePatterns: [
      { protocol: 'https', hostname: '**', pathname: '/**' },
    ],
  },
  env: {
    API_SECRET_TOKEN: 'hardcoded-next-secret-9999',
  },
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: [
          { key: 'Content-Security-Policy', value: "default-src 'self' 'unsafe-inline'" },
        ],
      },
    ];
  },
  async redirects() {
    return [
      { source: '/old-blog', destination: '/blog', permanent: true },
    ];
  },
};

export default nextConfig;
