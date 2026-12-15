import { useSearchParams } from "react-router-dom";
import DashboardLayout from "@/components/shell/DashboardLayout";
import { PageContainer, PageHeader } from "@/components/PageParts";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import RealBlocksTab from "./RealBlocksTab";
import TamperTab from "./TamperTab";
import ConceptsTab from "./ConceptsTab";
import ApplicationTab from "./ApplicationTab";

const TABS = [
  ["real", "1. Real blocks"],
  ["tamper", "2. Tamper test"],
  ["concepts", "3. How it works"],
  ["certificates", "4. Our certificates"],
] as const;

const BlockchainDemo = () => {
  const [params, setParams] = useSearchParams();
  const requested = params.get("tab");
  const tab = TABS.some(([value]) => value === requested) ? requested! : "real";

  return (
    <DashboardLayout>
      <PageContainer>
        <PageHeader
          title="Blockchain security demonstration"
          description="Inspect real Bitcoin blocks, see what tampering does, and see how the same ideas protect student certificates."
        />
        <Tabs value={tab} onValueChange={(value) => setParams({ tab: value }, { replace: true })}>
          <TabsList className="no-scrollbar mb-5 flex h-auto w-full justify-start overflow-x-auto">
            {TABS.map(([value, label]) => (
              <TabsTrigger key={value} value={value} className="shrink-0">{label}</TabsTrigger>
            ))}
          </TabsList>
          <TabsContent value="real" className="mt-0"><RealBlocksTab /></TabsContent>
          <TabsContent value="tamper" className="mt-0"><TamperTab /></TabsContent>
          <TabsContent value="concepts" className="mt-0"><ConceptsTab /></TabsContent>
          <TabsContent value="certificates" className="mt-0"><ApplicationTab /></TabsContent>
        </Tabs>
      </PageContainer>
    </DashboardLayout>
  );
};

export default BlockchainDemo;
