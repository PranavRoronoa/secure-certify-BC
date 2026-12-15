import { Activity, Award, FilePlus2, Home, ScanSearch, Share2, ShieldCheck, Users, type LucideIcon } from "lucide-react";

export interface NavItem {
  title: string;
  url: string;
}

/** A space is one job a person comes here to do. It holds the pages for that job. */
export interface NavSpace {
  title: string;
  icon: LucideIcon;
  items: NavItem[];
}

const blockchainDemo: NavItem = { title: "Blockchain demonstration", url: "/dashboard/blockchain-demo" };

const home = (url: string): NavSpace => ({ title: "Home", icon: Home, items: [{ title: "Home", url }] });

const check: NavSpace = {
  title: "Check",
  icon: ScanSearch,
  items: [
    { title: "Verify a certificate", url: "/dashboard/verify" },
    { title: "Check a file with AI", url: "/dashboard/ai-verify" },
    blockchainDemo,
  ],
};

const tracking: NavSpace = { title: "Tracking", icon: Activity, items: [{ title: "Track certificates", url: "/dashboard/tracking" }] };

export const spacesFor = (role: string | null | undefined): NavSpace[] => {
  switch (role) {
    case "certificate_provider":
      return [
        home("/provider"),
        { title: "Issue", icon: FilePlus2, items: [{ title: "Issue certificate", url: "/provider/issue" }] },
        {
          title: "Records",
          icon: Award,
          items: [
            { title: "Certificates", url: "/provider/certificates" },
            { title: "Revocations", url: "/provider/revocations" },
          ],
        },
        { title: "Check", icon: ScanSearch, items: [{ title: "Verification", url: "/provider/verification" }, blockchainDemo] },
        {
          title: "Activity",
          icon: Activity,
          items: [
            { title: "Tracking", url: "/provider/tracking" },
            { title: "Audit history", url: "/provider/audit" },
          ],
        },
      ];
    case "student":
      return [
        home("/dashboard"),
        { title: "Certificates", icon: Award, items: [{ title: "My certificates", url: "/dashboard/certificates" }] },
        { title: "Sharing", icon: Share2, items: [{ title: "Access requests and sharing", url: "/dashboard/requests" }] },
        check,
        tracking,
      ];
    case "interviewer":
      return [
        home("/dashboard"),
        {
          title: "Candidates",
          icon: Users,
          items: [
            { title: "Student search", url: "/dashboard/users" },
            { title: "Request access", url: "/dashboard/request-access" },
            { title: "My requests", url: "/dashboard/requests" },
            { title: "Shared certificates", url: "/dashboard/certificates" },
          ],
        },
        check,
        tracking,
      ];
    case "student_admin":
      return [
        home("/dashboard"),
        {
          title: "Records",
          icon: Award,
          items: [
            { title: "All certificates", url: "/dashboard/certificates" },
            { title: "Track certificates", url: "/dashboard/tracking" },
          ],
        },
        { title: "People", icon: Users, items: [{ title: "Manage users", url: "/dashboard/users" }] },
        { ...check, items: check.items.filter((i) => i !== blockchainDemo) },
        { title: "Security", icon: ShieldCheck, items: [{ title: "Security center", url: "/dashboard/security" }, blockchainDemo] },
      ];
    default:
      return [home("/dashboard"), tracking, check];
  }
};

export const accountLinksFor = (role: string | null | undefined): NavItem[] =>
  role === "certificate_provider"
    ? [
        { title: "Profile", url: "/dashboard/profile" },
        { title: "Settings", url: "/provider/settings" },
      ]
    : [{ title: "Profile", url: "/dashboard/profile" }];

export const isCurrent = (pathname: string, url: string) =>
  url === "/dashboard" || url === "/provider" ? pathname === url : pathname === url || pathname.startsWith(`${url}/`);

export const ROLE_NAMES: Record<string, string> = {
  student: "Student",
  interviewer: "Interviewer",
  student_admin: "Administrator",
  certificate_provider: "Certificate provider",
};
