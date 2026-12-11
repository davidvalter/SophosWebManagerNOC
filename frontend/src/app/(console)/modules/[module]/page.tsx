import { notFound } from "next/navigation";
import { ModuleWorkbench } from "@/components/module-workbench";
import type { SophosModule } from "@/types/api";

const supportedModules = new Set<SophosModule>([
  "access-profiles",
  "users",
  "hosts",
  "firewall-rules",
]);

export default async function ModulePage({
  params,
}: {
  params: Promise<{ module: string }>;
}) {
  const { module } = await params;
  if (!supportedModules.has(module as SophosModule)) notFound();
  return <ModuleWorkbench module={module as SophosModule} />;
}
