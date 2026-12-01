program jevban;

(* jevban: fail2ban for web attackers, with a Jev-style decision model as
   the judge. It follows Apache access logs, flags requests that look like
   security probes (/.env, /wp-login.php, ../, ${jndi:, sqlmap, ...), asks
   the decision API (OpenJev or the hosted Jev API, POST /v1/systemone)
   whether that client is attacking, and hands the ones that are to the
   firewall (iptables, nftables, ufw, firewalld, a fail2ban jail, netsh). *)

{$I jevban.inc}
{$IFDEF WINDOWS}{$APPTYPE CONSOLE}{$ENDIF}

uses
  {$IFDEF UNIX}cthreads, BaseUnix,{$ENDIF}
  {$IFDEF WINDOWS}{$IFDEF FPC}Windows{$ELSE}Winapi.Windows{$ENDIF},{$ENDIF}
  SysUtils, Ban.Compat, Classes,
  Ban.Config, Ban.Tail, Ban.Engine, Ban.Jev;

var
  Cfg: TBanConfig;
  Engine: TBanEngine;
  Tailer: TLogTailer;
  Lines: TStringList;
  Line: string;
  Stopping: Boolean = False;
  Stopped: Boolean = False;   { the daemon loop has saved its bans and run actionstop }

{$IFDEF UNIX}
procedure OnSignal(ASig: cint); cdecl;
begin
  { the first signal stops cleanly (bans saved, actionstop); a second one
    does not wait for a model decision in progress }
  if Stopping then
    FpExit(128 + ASig);
  Stopping := True;
  DeciderAbort := True;
end;

procedure InstallSignals;
begin
  FpSignal(SIGTERM, @OnSignal);
  FpSignal(SIGINT, @OnSignal);
  FpSignal(SIGPIPE, signalhandler(SIG_IGN));
  FpSignal(SIGHUP, signalhandler(SIG_IGN));
end;
{$ELSE}
(* Ctrl+C, Ctrl+Break, closing the console, logoff, shutdown: the same clean
   stop. For the last three Windows ends the process as soon as this returns,
   so it waits (Windows allows about 5 s) for the main loop to finish *)
function OnConsoleCtrl(ACtrlType: DWORD): BOOL; stdcall;
var
  I: Integer;
begin
  if Stopping and ((ACtrlType = CTRL_C_EVENT) or (ACtrlType = CTRL_BREAK_EVENT)) then
    ExitProcess(130);
  Stopping := True;
  DeciderAbort := True;
  if (ACtrlType = CTRL_CLOSE_EVENT) or (ACtrlType = CTRL_LOGOFF_EVENT) or (ACtrlType = CTRL_SHUTDOWN_EVENT) then
    for I := 1 to 45 do
    begin
      if Stopped then
        Break;
      Sleep(100);
    end;
  Result := True;
end;

procedure InstallSignals;
begin
  SetConsoleCtrlHandler(@OnConsoleCtrl, True);
end;
{$ENDIF}

{ --eval lines: "attack[:category]<TAB>log line" or "benign[:category]<TAB>log line" }
function SplitLabel(const ALine: string; out ATruth: Integer; out ACategory: string): string;
var
  LTab, LColon: Integer;
  LLabel: string;
begin
  ATruth := CTruthUnknown;
  ACategory := '';
  Result := ALine;
  LTab := Pos(#9, ALine);
  if LTab = 0 then
    Exit;
  LLabel := LowerCase(Trim(Copy(ALine, 1, LTab - 1)));
  LColon := Pos(':', LLabel);
  if LColon > 0 then
  begin
    ACategory := Copy(LLabel, 1, LColon - 1) + ':' + Copy(LLabel, LColon + 1, MaxInt);
    LLabel := Copy(LLabel, 1, LColon - 1);
  end;
  if LLabel = 'attack' then
    ATruth := CTruthAttack
  else if LLabel = 'benign' then
    ATruth := CTruthBenign
  else
    Exit;
  Result := Copy(ALine, LTab + 1, MaxInt);
end;

procedure WriteDigest;
var
  LText: string;
  F: TFileStream;
begin
  LText := Engine.DigestReport(Tailer.FileNames);
  if Cfg.DigestOut = '' then
    WriteStdOut(LText)
  else
  begin
    F := TFileStream.Create(Cfg.DigestOut, fmCreate);
    try
      if LText <> '' then
        WriteStreamStr(F, LText);
    finally
      F.Free;
    end;
  end;
  { to standard error, so a report on standard output stays clean }
  WriteLn(ErrOutput, Format('jevban: digest of %s, %d characters (about %d tokens)%s', [Tailer.FileNames,
    Length(LText), Round(Length(LText) / 3.5), BoolToStr(Cfg.DigestOut <> '', ' -> ' + Cfg.DigestOut, '')]));
end;

procedure RunTest;
var
  I, LTruth: Integer;
  LText, LCategory: string;
begin
  for I := 0 to Cfg.LogPaths.Count - 1 do
    if not FileExists(Cfg.LogPaths[I]) then
      raise EArgumentException.CreateFmt('%s not found', [Cfg.LogPaths[I]]);
  Engine.InitDecider;
  Engine.Log(Format('test run over %s, decider %s', [Tailer.FileNames, Engine.Describe]));
  while not Stopping and Tailer.Poll(Lines) do
  begin
    for I := 0 to Lines.Count - 1 do
    begin
      if Stopping then
        Break;
      Line := Lines[I];
      if Cfg.EvalMode then
      begin
        if (Line = '') or (Line[1] = '#') then
          Continue;
        LText := SplitLabel(Line, LTruth, LCategory);
        Engine.Feed(LText, LTruth, LCategory, Lines.Objects[I]);
      end
      else
        Engine.Feed(Line, CTruthUnknown, '', Lines.Objects[I]);
    end;
    Lines.Clear;
  end;
  Engine.FlushAll;
  Engine.Log(Engine.Summary);
  if Cfg.EvalMode then
    Engine.EvalReport(Cfg.EvalJson);
  if Cfg.DigestMode then
    WriteDigest;
end;

{ the model may use every core; the web server should still come first }
procedure LowerPriority;
begin
  if Cfg.Nice <= 0 then
    Exit;
  {$IFDEF UNIX}
  { setpriority, not FpNice: x86-64 Linux has no nice syscall, and FPC 3.2.2's
    FpNice fails there with EINVAL. Threads started later (the decider worker,
    llama.cpp's pool) inherit it }
  if FpSetPriority(0, 0, Cfg.Nice) <> 0 then
    WriteLn(ErrOutput, 'jevban: could not lower the priority (errno ', FpGetErrno, ')');
  {$ENDIF}
  {$IFDEF WINDOWS}
  SetPriorityClass(GetCurrentProcess, BELOW_NORMAL_PRIORITY_CLASS);
  {$ENDIF}
end;

procedure RunDaemon;
var
  I: Integer;
begin
  LowerPriority;
  Engine.Start;
  Engine.InitDecider;
  Engine.Log(Format('following %s; decider %s; action %s%s', [Tailer.FileNames, Engine.Describe, Cfg.ActionType,
    BoolToStr(Cfg.DryRun, ' (dry run)', '')]));
  while not Stopping do
  begin
    Lines.Clear;
    if Tailer.Poll(Lines) then
      for I := 0 to Lines.Count - 1 do
      begin
        Engine.Feed(Lines[I], CTruthUnknown, '', Lines.Objects[I]);
        if Stopping then
          Break;
      end;
    Engine.Tick;
    if Lines.Count = 0 then
      Sleep(Cfg.PollMs);
  end;
  Engine.Log('stopping: ' + Engine.Summary);
  Engine.Stop;
  Stopped := True;
end;

begin
  Cfg := TBanConfig.Create;
  Engine := nil;
  Tailer := nil;
  Lines := TStringList.Create;
  try
    try
      if not Cfg.Load then
        Exit;
      Cfg.Validate;
      Engine := TBanEngine.Create(Cfg);
      if Cfg.ListBans then
      begin
        Engine.PrintBans;
        Exit;
      end;
      InstallSignals;
      Tailer := TLogTailer.Create(Cfg.LogPaths, Cfg.FromStart);
      if Cfg.TestMode then
        RunTest
      else
        RunDaemon;
    except
      on E: EArgumentException do
      begin
        WriteLn(ErrOutput, 'jevban: ', E.Message);
        ExitCode := 2;
      end;
      on E: Exception do
      begin
        WriteLn(ErrOutput, 'jevban: ', E.ClassName, ': ', E.Message);
        ExitCode := 1;
      end;
    end;
  finally
    Tailer.Free;
    Engine.Free;
    Lines.Free;
    Cfg.Free;
  end;
end.
