import { useState } from "react";
import { useAuth } from "@/contexts/AuthContext";
import { supabase } from "@/integrations/supabase/client";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { UserSearch } from "lucide-react";
import DashboardLayout from "@/components/DashboardLayout";
import { PageContainer, PageHeader } from "@/components/PageParts";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";

const RequestAccess = () => {
  const { user } = useAuth();
  const { toast } = useToast();
  const [studentUid, setStudentUid] = useState("");
  const [loading, setLoading] = useState(false);

  const handleRequestAccess = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!studentUid.trim()) {
      toast({
        title: "Error",
        description: "Please enter a student UID",
        variant: "destructive",
      });
      return;
    }

    setLoading(true);
    try {
      // First, find the student by their UID.
      // Deliberately NOT .maybeSingle(): it resolves to row[0] when several
      // rows match, which would silently target the wrong student.
      const { data: studentMatches, error: profileError } = await supabase
        .from("profiles")
        .select("id")
        .eq("student_uid", studentUid.trim());

      if (profileError) throw profileError;

      const matches = Array.isArray(studentMatches) ? studentMatches : [];
      if (matches.length > 1) {
        toast({
          title: "Error",
          description: "More than one profile is registered with this Student UID, so this action cannot be completed safely. Please contact an administrator.",
          variant: "destructive",
        });
        setLoading(false);
        return;
      }

      const studentProfile = matches[0];
      if (!studentProfile) {
        toast({
          title: "Error",
          description: "Student not found with this UID",
          variant: "destructive",
        });
        setLoading(false);
        return;
      }

      // Check if request already exists
      const { data: existingRequest, error: checkError } = await supabase
        .from("access_requests")
        .select("id, status")
        .eq("interviewer_id", user?.id)
        .eq("student_id", studentProfile.id)
        .maybeSingle();

      if (checkError) throw checkError;

      if (existingRequest) {
        toast({
          title: "Info",
          description: `You already have a ${existingRequest.status} request for this student`,
        });
        setLoading(false);
        return;
      }

      // Create the access request
      const { error: insertError } = await supabase
        .from("access_requests")
        .insert({
          interviewer_id: user?.id,
          student_id: studentProfile.id,
          student_uid: studentUid.trim(),
          status: "pending",
        });

      if (insertError) throw insertError;

      toast({
        title: "Success",
        description: "Access request sent successfully",
      });
      setStudentUid("");
    } catch (error: any) {
      console.error("Error creating access request:", error);
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to send access request"),
        variant: "destructive",
      });
    } finally {
      setLoading(false);
    }
  };

  return (
    <DashboardLayout>
      <PageContainer className="max-w-2xl">
        <PageHeader
          title="Request Certificate Access"
          description="Enter a student's UID to request access to their certificates"
        />

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <UserSearch className="h-5 w-5" />
              Student Lookup
            </CardTitle>
            <CardDescription>
              The student will receive your request and can choose which certificates to share with you
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleRequestAccess} className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="studentUid">Student UID</Label>
                <Input
                  id="studentUid"
                  placeholder="Enter student UID (e.g., 12345)"
                  value={studentUid}
                  onChange={(e) => setStudentUid(e.target.value)}
                  disabled={loading}
                />
              </div>
              <Button type="submit" disabled={loading} className="w-full">
                {loading ? "Sending Request..." : "Send Access Request"}
              </Button>
            </form>
          </CardContent>
        </Card>
      </PageContainer>
    </DashboardLayout>
  );
};

export default RequestAccess;
