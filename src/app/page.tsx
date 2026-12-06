"use client";

import LiquidMetalHero from "@/components/ui/liquid-metal-hero";
import { useRouter } from "next/navigation";

export default function Home() {
  const router = useRouter();
  return (
    <LiquidMetalHero
      badge="AI-Powered Cybersecurity"
      title="CyberGuard AI"
      subtitle="Detect, analyze, and respond to evolving cyber threats with intelligent security built for modern teams."
      primaryCtaLabel="Secure Your Business"
      secondaryCtaLabel="Analyze Threats"
      onPrimaryCtaClick={() => router.push("/dashboard")}
      onSecondaryCtaClick={() => router.push("/dashboard/analyze")}
      features={["Real-Time Threat Detection",
  "AI-Powered Analysis",
  "24/7 Security Monitoring"]}
    />
  );
}
