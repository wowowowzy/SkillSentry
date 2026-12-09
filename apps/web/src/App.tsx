import { Navigate, Route, Routes } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Loader2, ShieldHalf } from "lucide-react";
import { api } from "@/lib/api";
import { ChatPage } from "@/pages/Chat";
import { LoginPage } from "@/pages/Login";
import { ReportPage } from "@/pages/ReportPage";
import { PublicReportPage } from "@/pages/PublicReport";
import { AdminPage } from "@/pages/Admin";
import { TermsPage } from "@/pages/Terms";
import { TermsGate } from "@/components/TermsGate";

function Splash(): React.JSX.Element {
  return (
    <div className="grid-fade flex min-h-full items-center justify-center">
      <div className="flex flex-col items-center gap-3 text-muted-foreground">
        <ShieldHalf className="h-8 w-8 text-primary" />
        <div className="flex items-center gap-2 text-sm">
          <Loader2 className="h-4 w-4 animate-spin" /> 正在加载…
        </div>
      </div>
    </div>
  );
}

export default function App(): React.JSX.Element {
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: api.me,
    retry: 1,
    staleTime: 30_000,
  });

  const me = meQuery.data ?? null;

  return (
    <TermsGate>
      <Routes>
        <Route path="/terms" element={<TermsPage />} />
        <Route path="/r/:slug" element={<PublicReportPage />} />
        <Route path="/login" element={<LoginPage />} />
        <Route
          path="/*"
          element={
            meQuery.isLoading ? (
              <Splash />
            ) : !me?.user ? (
              <LoginPage />
            ) : (
              <Routes>
                <Route path="/" element={<ChatPage me={me} />} />
                <Route path="/c/:id" element={<ChatPage me={me} />} />
                <Route path="/report/:id" element={<ReportPage me={me} />} />
                <Route
                  path="/admin"
                  element={me.user.role === "admin" ? <AdminPage me={me} /> : <Navigate to="/" replace />}
                />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            )
          }
        />
      </Routes>
    </TermsGate>
  );
}
