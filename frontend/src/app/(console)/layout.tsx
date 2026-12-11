import type { ReactNode } from "react";
import { ConsoleGuard } from "@/components/console-shell";

export default function ConsoleLayout({ children }: { children: ReactNode }) {
  return <ConsoleGuard>{children}</ConsoleGuard>;
}
