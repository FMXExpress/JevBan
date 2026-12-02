unit Ban.Engine;

(* One access-log line at a time:

     parse -> ignoreip? -> already banned? -> signature score (+ 4xx flood)
       -> below suspicious_score: just remember it as context
       -> otherwise ask the decider about this client:
            jev:   queue the client; every batch_interval seconds (or
                   batch_lines lines, or batch_clients queued clients) POST
                   all queued clients to /v1/systemone in one request, one
                   question each; per flagged request,
                   P(malicious) >= threshold is a strike,
                   >= instant_threshold bans at once
            rules: score >= rules_min_score is a strike,
                   >= rules_instant_score bans at once
       -> maxretry strikes within findtime: ban for bantime (doubling for
          repeat offenders when bantime.increment is on, up to maxtime)

   A verdict is reused for cache_secs, so a scanner firing 200 probes is one
   question in one batch, not 200 calls; past max_per_minute requests the
   rules decide. Bans survive a restart in the state file.

   The model never overrides the hard rules: a request scoring override_score
   (the weight-10 signatures: /.env, ../, ${jndi:, union select, sqlmap) is a
   strike at once, without a question, so an obvious scanner is banned while
   it is still probing. The model judges the middle ground, and a p between
   review_threshold and threshold is logged as REVIEW. With shadow = 1 the
   model's verdicts are only logged; the rules ban. --eval replays a labelled
   log and counts both against the labels.

   The live daemon asks the decider on a worker thread (TDeciderWorker): a
   batch can take minutes on a CPU, and meanwhile the log is still read, hard
   rules still ban and expired bans are still lifted. --test and --eval ask
   inline, so a replay is deterministic. *)

{$I jevban.inc}

interface

uses
  SysUtils, Ban.Compat, Classes, Math, Contnrs, SyncObjs, Ban.Json,
  Ban.Net, Ban.Hash, Ban.Apache, Ban.LogFormats, Ban.Digest, Ban.Cloudflare, Ban.Signatures, Ban.BadPaths, Ban.Jev, Ban.Local, Ban.Firewall, Ban.Config, Ban.Llama;

const
  { --eval labels }
  CTruthUnknown = -1;
  CTruthBenign = 0;
  CTruthAttack = 1;

type
  { a flagged request waiting for the decider }
  TPendingLine = class
  public
    Summary: string;         { for the log }
    ModelText: string;       { for the decider (CompactSummary) }
    Tags: string;
    Score: Integer;
    Truth: Integer;
    Category: string;
    AgentOnly: Boolean;      { flagged for its user agent alone, and answered below 400 }
  end;

  { true/false positives and negatives of strike decisions, per request }
  TConfusion = record
    TP, FP, FN, TN: Int64;
  end;

  { --eval: what happened to one labelled client }
  TEvalClient = class
  public
    Attack: Boolean;         { sent at least one attack request }
    Category: string;        { its first attack category, else its benign one }
    Requests: Integer;       { labelled requests seen before any ban }
    AttackRequests: Integer; { ... of which attacks: they reached the server }
    FirstAttack: Int64;      { log time of the first attack request }
    BannedAt: Int64;         { log time of the ban; 0 = not banned }
  end;

  { --eval: per-category request counts }
  TEvalCategory = class
  public
    Rules, Live: TConfusion;
  end;

  TClient = class
  public
    IpText: string;
    Ip: TIpAddr;
    Recent: TStringList;     { compact request lines for the decider, oldest first }
    Agent: string;           { the user agent it came with first }
    Strikes: array of Int64;
    LastSeen: Int64;
    FloodStart: Int64;
    FloodCount: Integer;
    LoggedIn: Boolean;       { a login POST was answered with a redirect: it signed in }
    ScanStart: Int64;        { distinct 404 paths in the scan window }
    ProbeStart: Int64;       { distinct 4xx file probes in the probe window }
    VerdictAt: Int64;        { 0 = no verdict yet }
    VerdictMal: Double;
    VerdictIntent: string;
    JudgedCount: Integer;    { flagged requests the decider has judged }
    SinceVerdict: Integer;   { flagged requests since, covered by a reused pass }
    PendingSince: Int64;
    Queued: Boolean;
    InFlight: Boolean;       { a batch with this client is with the decider }
  private
    (* created when first used: most clients are visitors that never 404, never
       reach the decider and never queue, and a flood holds hundreds of
       thousands of clients (1.5 KB each with every list made up front) *)
    FScanPaths, FProbePaths, FJudgedTags, FPendingTags: TStringList;
    FPending: TFPObjectList;
    function GetScanPaths: TStringList;
    function GetProbePaths: TStringList;
    function GetJudgedTags: TStringList;
    function GetPending: TFPObjectList;
    function GetPendingTags: TStringList;
  public
    constructor Create;
    destructor Destroy; override;
    property ScanPaths: TStringList read GetScanPaths;
    property ProbePaths: TStringList read GetProbePaths;
    { signature tags the decider has seen from this client }
    property JudgedTags: TStringList read GetJudgedTags;
    { TPendingLine waiting for the batch; set to nil when a job takes them over }
    property Pending: TFPObjectList read GetPending write FPending;
    { all tags of the pending requests (sent to the decider) }
    property PendingTags: TStringList read GetPendingTags;
  end;

  TBanRecord = class
  public
    Ip: TIpAddr;
    IpText: string;
    Since: Int64;
    Expires: Int64;
    Count: Integer;          { bans so far: bantime.increment }
    Active: Boolean;
    Reason: string;
  end;

  { one batch for the decider: the clients, what the model sees, the verdicts }
  TDecideJob = class
  public
    Clients: TList;          { TClient, kept alive by InFlight }
    Lines: TFPObjectList;    { per client, a TFPObjectList of its TPendingLine }
    Items: TList;            { TJevItem, one per client }
    Ok: Boolean;
    Error: string;
    Ms: Int64;
    constructor Create;
    destructor Destroy; override;
  end;

  { asks the decider on its own thread: jobs in, finished jobs out }
  TDeciderWorker = class(TThread)
  private
    FDecider: TDecider;
    FLock: TCriticalSection;
    FTodo, FDone: TList;
    FWake: TEvent;
  protected
    procedure Execute; override;
  public
    constructor Create(ADecider: TDecider);
    destructor Destroy; override;
    procedure Submit(AJob: TDecideJob);
    { a finished job, or nil }
    function Collect: TDecideJob;
    function Busy: Integer;
  end;

  { hard-rule strikes of one address over longtime, past the client's own memory }
  TLongHits = class
  public
    Times: array of Int64;
  end;

  { the addresses of one /24 (/64) that recently earned hard-rule strikes }
  TNetHeat = class
  public
    Ips: TStringList;        { address -> Objects: PtrInt(last strike time) }
    HotUntil: Int64;
    constructor Create;
    destructor Destroy; override;
  end;

  TBanStats = record
    Lines, Parsed, Ignored, Suspicious, HardRules, DeciderCalls, DeciderClients, DeciderErrors, DeciderBusy,
      Reviews, Strikes, Bans, Unbans: Int64;
  end;

  TBanEngine = class
  private
    FCfg: TBanConfig;
    FSigs: TSignatureSet;
    FDecider: TDecider;      { nil in rules mode, or when the local model could not be loaded }
    FAction: TBanAction;
    FActions: TActionWorker; { live daemon only: runs FAction off this thread }
    FLogLock: TCriticalSection;
    FLastSave: QWord;
    FClients: TStrMap;       { ip -> TClient (owned) }
    FDigest: TDigest;        { --digest only }
    FCloudflareNets: TCidrList;
    FProxySeen, FProxyHits: Integer;   { the first lines, checked for a proxy in front }
    FPurgeNow: Int64;
    FBans: TStringList;      { ip -> TBanRecord }
    FMinute: Int64;
    FMinuteCalls: Integer;
    FLastPurge: Int64;
    FLastErrLog: Int64;
    FErrsSinceLog: Integer;
    FDirty: Boolean;
    FBusySinceLog: Integer;
    FLastBusyLog: Int64;
    FLog: TFileStream;
    FQueue: TList;           { TClient waiting for the next batch, oldest first }
    FLinesSinceFlush: Integer;
    FLastNow: Int64;
    FBad: TBadPaths;         { nil when badpaths = off }
    FWorker: TDeciderWorker; { live daemon only }
    FLongHits: TStrMap;      { address -> TLongHits (owned) }
    FStrikeCap: Integer;     { strikes one verdict may still give; -1 = no limit }
    FNets: TStrMap;          { subnet -> TNetHeat (owned) }
    { --eval: strike decisions per labelled request, rules alone and the whole pipeline }
    FEvalRules, FEvalLive: TConfusion;
    FEvalAfterBan: array[CTruthBenign..CTruthAttack] of Int64;
    FEvalClients: TStringList;   { ip -> TEvalClient }
    FEvalCats: TStringList;      { category -> TEvalCategory }
    FEvalStart: TDateTime;
    procedure Count(var AConf: TConfusion; ATruth: Integer; AStrike: Boolean);
    { one labelled request decided: rules alone, and the live pipeline }
    procedure CountEval(ATruth: Integer; const ACategory: string; ARulesStrike, ALiveStrike: Boolean);
    function GetClient(const E: TAccessEntry; ANow: Int64): TClient;
    procedure Judge(C: TClient; const ASummary, AModelText, ATags: string; AScore, ATruth: Integer;
      const ACategory: string; ANow: Int64; AAgentOnly: Boolean = False);
    { a fresh verdict, or a pass that still covers what the client is doing }
    function VerdictReusable(C: TClient; const ATags: string; ANow: Int64): Boolean;
    { the one place a flagged request is decided. AMal < 0: no model verdict
      (rules mode, a hard rule, the decider unavailable) }
    procedure Decide(C: TClient; const ASummary, ATags: string; AScore, ATruth: Integer;
      const ACategory: string; AMal: Double; const AIntent, AHow: string; ANow: Int64; AAgentOnly: Boolean = False);
    function IsBanned(const AIp: string): Boolean;
    procedure MaybeFlush(ANow: Int64);
    procedure Flush(ANow: Int64);
    procedure ApplyJob(AJob: TDecideJob; ANow: Int64);
    procedure CollectResults;
    procedure AddStrike(C: TClient; ANow: Int64; AInstant: Boolean; const AReason: string);
    function LiveStrikes(C: TClient; ANow: Int64): Integer;
    procedure BanClient(C: TClient; const AReason: string);
    procedure BanAddress(const AIp: TIpAddr; const AReason: string);
    { a probe (score >= rules_min_score), whatever the decider makes of it: counts
      toward the slow-scanner and subnet rules }
    procedure ProbeHit(C: TClient; ANow: Int64; const AReason: string);
    procedure Purge(ANow: Int64);
    procedure EvictOldest(ACount: Integer);
    procedure DropClients(ALimit: Int64; AByLastSeen: Boolean);
    procedure LoadState;
    procedure SaveState;
    procedure ActionBan(const AIp: TIpAddr; ASecs: Int64);
    procedure ActionUnban(const AIp: TIpAddr);
  public
    Stats: TBanStats;
    constructor Create(ACfg: TBanConfig);
    destructor Destroy; override;
    procedure Log(const AMsg: string);
    { state, actionstart, re-ban what is still banned }
    procedure Start;
    { state, actionstop when cleanup_on_exit }
    procedure Stop;
    { ATruth: a --eval label (CTruth*) }
    { ALayout: the line's W3C (IIS) columns from the tailer, or nil }
    { --digest: the report (empty unless DigestMode) }
    function DigestReport(const AFiles: string): string;
    procedure Feed(const ALine: string; ATruth: Integer = CTruthUnknown; const ACategory: string = '';
      ALayout: TObject = nil);
    { --eval: the counts against the labels; AJsonFile <> '': also as JSON }
    procedure EvalReport(const AJsonFile: string = '');
    { unbans the expired, forgets idle clients, saves the state }
    procedure Tick;
    { the remote client, or the local model (downloaded on first use); on
      failure logs why and leaves the rules to decide }
    procedure InitDecider;
    { asks the decider about everything still queued (end of --test) }
    procedure FlushAll;
    function Describe: string;
    procedure PrintBans;
    function Summary: string;
  end;

implementation

{ TClient }

constructor TClient.Create;
begin
  inherited Create;
  Recent := TStringList.Create;
end;

destructor TClient.Destroy;
begin
  FPendingTags.Free;
  FPending.Free;
  FJudgedTags.Free;
  FScanPaths.Free;
  FProbePaths.Free;
  Recent.Free;
  inherited Destroy;
end;

function SortedSet: TStringList;
begin
  Result := TStringList.Create;
  Result.Sorted := True;
  Result.Duplicates := dupIgnore;
end;

function TClient.GetScanPaths: TStringList;
begin
  if FScanPaths = nil then
    FScanPaths := SortedSet;
  Result := FScanPaths;
end;

function TClient.GetProbePaths: TStringList;
begin
  if FProbePaths = nil then
    FProbePaths := SortedSet;
  Result := FProbePaths;
end;

function TClient.GetJudgedTags: TStringList;
begin
  if FJudgedTags = nil then
    FJudgedTags := SortedSet;
  Result := FJudgedTags;
end;

function TClient.GetPending: TFPObjectList;
begin
  if FPending = nil then
    FPending := TFPObjectList.Create(True);
  Result := FPending;
end;

function TClient.GetPendingTags: TStringList;
begin
  if FPendingTags = nil then
    FPendingTags := TStringList.Create;
  Result := FPendingTags;
end;

{ TNetHeat }

constructor TNetHeat.Create;
begin
  inherited Create;
  Ips := TStringList.Create;
  Ips.Sorted := True;
end;

destructor TNetHeat.Destroy;
begin
  Ips.Free;
  inherited Destroy;
end;

{ TDecideJob }

constructor TDecideJob.Create;
begin
  inherited Create;
  Clients := TList.Create;
  Lines := TFPObjectList.Create(True);
  Items := TList.Create;
end;

destructor TDecideJob.Destroy;
var
  I: Integer;
begin
  for I := 0 to Items.Count - 1 do
    TJevItem(Items[I]).Free;
  Items.Free;
  Lines.Free;
  Clients.Free;
  inherited Destroy;
end;

{ TDeciderWorker }

constructor TDeciderWorker.Create(ADecider: TDecider);
begin
  FDecider := ADecider;
  FLock := TCriticalSection.Create;
  FTodo := TList.Create;
  FDone := TList.Create;
  FWake := TEvent.Create(nil, False, False, '');
  inherited Create(False);
end;

destructor TDeciderWorker.Destroy;
var
  I: Integer;
begin
  Terminate;
  FWake.SetEvent;
  WaitFor;
  for I := 0 to FTodo.Count - 1 do
    TDecideJob(FTodo[I]).Free;
  for I := 0 to FDone.Count - 1 do
    TDecideJob(FDone[I]).Free;
  FTodo.Free;
  FDone.Free;
  FWake.Free;
  FLock.Free;
  inherited Destroy;
end;

procedure TDeciderWorker.Execute;
var
  LJob: TDecideJob;
begin
  { the FPU mask is per thread, and ggml's kernels need the C default }
  SetExceptionMask([exInvalidOp, exDenormalized, exZeroDivide, exOverflow, exUnderflow, exPrecision]);
  while not Terminated do
  begin
    FLock.Enter;
    try
      if FTodo.Count > 0 then
      begin
        LJob := TDecideJob(FTodo[0]);
        FTodo.Delete(0);
      end
      else
        LJob := nil;
    finally
      FLock.Leave;
    end;
    if LJob = nil then
    begin
      FWake.WaitFor(500);
      Continue;
    end;
    LJob.Ok := FDecider.Decide(LJob.Items, LJob.Error, LJob.Ms);
    FLock.Enter;
    try
      FDone.Add(LJob);
    finally
      FLock.Leave;
    end;
  end;
end;

procedure TDeciderWorker.Submit(AJob: TDecideJob);
begin
  FLock.Enter;
  try
    FTodo.Add(AJob);
  finally
    FLock.Leave;
  end;
  FWake.SetEvent;
end;

function TDeciderWorker.Collect: TDecideJob;
begin
  Result := nil;
  FLock.Enter;
  try
    if FDone.Count > 0 then
    begin
      Result := TDecideJob(FDone[0]);
      FDone.Delete(0);
    end;
  finally
    FLock.Leave;
  end;
end;

function TDeciderWorker.Busy: Integer;
begin
  FLock.Enter;
  try
    Result := FTodo.Count;
  finally
    FLock.Leave;
  end;
end;

{ TBanEngine }

constructor TBanEngine.Create(ACfg: TBanConfig);
begin
  inherited Create;
  FCfg := ACfg;
  FSigs := TSignatureSet.Create(FCfg.BuiltinSignatures);
  if FCfg.SignatureFile <> '' then
    FSigs.LoadFile(FCfg.SignatureFile);
  FQueue := TList.Create;
  if FCfg.BadPathsFile <> '' then
  begin
    FBad := TBadPaths.Create;
    FBad.LoadFile(FCfg.BadPathsFile);
  end;
  FEvalClients := TStringList.Create;
  FEvalClients.Sorted := True;
  FEvalClients.OwnsObjects := True;
  FLongHits := TStrMap.Create(True, 1024);
  FNets := TStrMap.Create(True, 1024);
  FEvalCats := TStringList.Create;
  if FCfg.DigestMode then
    FDigest := TDigest.Create;
  FEvalCats.Sorted := True;
  FEvalCats.OwnsObjects := True;
  FEvalStart := Now;
  FStrikeCap := -1;
  FAction := TBanAction.Create(Log);
  FLogLock := TCriticalSection.Create;
  FAction.Kind := FCfg.ActionType;
  FAction.Name := FCfg.ActionName;
  FAction.Port := FCfg.Port;
  FAction.Jail := FCfg.Jail;
  FAction.StartCmd := FCfg.ActionStart;
  FAction.StopCmd := FCfg.ActionStop;
  FAction.BanCmd := FCfg.ActionBan;
  FAction.UnbanCmd := FCfg.ActionUnban;
  FAction.DryRun := FCfg.DryRun;
  FAction.ApplyPreset;
  if FCfg.CfAccount <> '' then
  begin
    FAction.Cloudflare := TCloudflare.Create(Log);
    FAction.Cloudflare.AccountId := FCfg.CfAccount;
    FAction.Cloudflare.Token := FCfg.CfToken;
    FAction.Cloudflare.ListName := FCfg.CfList;
    FAction.Cloudflare.Zones := FCfg.CfZones;
    FAction.Cloudflare.MakeRules := FCfg.CfRules;
    FAction.Cloudflare.MaxItems := FCfg.CfMaxItems;
    FAction.Cloudflare.ApiBase := FCfg.CfApi;
    FAction.Cloudflare.DryRun := FCfg.DryRun;
  end;
  FCloudflareNets := ParseCidrList(CCloudflareRanges);
  FClients := TStrMap.Create(True, 1024);
  FBans := TStringList.Create;
  FBans.Sorted := True;
  FBans.OwnsObjects := True;
  if (FCfg.LogFile <> '') and not FCfg.TestMode then
  begin
    ForceDirectories(ExtractFileDir(ExpandFileName(FCfg.LogFile)));
    if FileExists(FCfg.LogFile) then
      FLog := TFileStream.Create(FCfg.LogFile, fmOpenWrite or fmShareDenyNone)
    else
      FLog := TFileStream.Create(FCfg.LogFile, fmCreate);
    FLog.Seek(0, soEnd);
  end;
end;

destructor TBanEngine.Destroy;
begin
  FWorker.Free;   { before the decider it uses }
  FLog.Free;
  FEvalClients.Free;
  FEvalCats.Free;
  FDigest.Free;
  FNets.Free;
  FLongHits.Free;
  FBad.Free;
  FQueue.Free;
  FBans.Free;
  FClients.Free;
  FreeAndNil(FActions);   { before the action it runs }
  FAction.Free;
  FLogLock.Free;
  FDecider.Free;
  FSigs.Free;
  inherited Destroy;
end;

procedure TBanEngine.Log(const AMsg: string);
var
  LLine: string;
begin
  { --digest writes the report, not a line per decision }
  if FDigest <> nil then
    Exit;
  LLine := FormatDateTime('yyyy-mm-dd hh:nn:ss', Now) + ' jevban: ' + AMsg;
  { the action worker logs too }
  FLogLock.Enter;
  try
    WriteLn(LLine);
    System.Flush(Output);
    if FLog <> nil then
    begin
      LLine := LLine + LineEnding;
      WriteStreamStr(FLog, LLine);
    end;
  finally
    FLogLock.Leave;
  end;
end;

procedure TBanEngine.ActionBan(const AIp: TIpAddr; ASecs: Int64);
begin
  if FActions <> nil then
    FActions.Ban(AIp, ASecs)
  else
    FAction.Ban(AIp, ASecs);
end;

procedure TBanEngine.ActionUnban(const AIp: TIpAddr);
begin
  if FActions <> nil then
    FActions.Unban(AIp)
  else
    FAction.Unban(AIp);
end;

procedure TBanEngine.EvictOldest(ACount: Integer);
var
  LSeen: array of Int64;
  I, N: Integer;
  LCutoff: Int64;

  procedure Sort(L, R: Integer);
  var
    I, J: Integer;
    P, T: Int64;
  begin
    while L < R do
    begin
      I := L;
      J := R;
      P := LSeen[(L + R) div 2];
      repeat
        while LSeen[I] < P do
          Inc(I);
        while LSeen[J] > P do
          Dec(J);
        if I <= J then
        begin
          T := LSeen[I];
          LSeen[I] := LSeen[J];
          LSeen[J] := T;
          Inc(I);
          Dec(J);
        end;
      until I > J;
      if J - L < R - I then
      begin
        Sort(L, J);
        L := I;
      end
      else
      begin
        Sort(I, R);
        R := J;
      end;
    end;
  end;

begin
  N := 0;
  SetLength(LSeen, FClients.Count);
  for I := 0 to FClients.Capacity - 1 do
    if FClients.Used(I) then
    begin
      LSeen[N] := TClient(FClients.ValueAt(I)).LastSeen;
      Inc(N);
    end;
  if N = 0 then
    Exit;
  Sort(0, N - 1);
  LCutoff := LSeen[Min(ACount, N) - 1];
  DropClients(LCutoff, True);
end;

procedure TBanEngine.DropClients(ALimit: Int64; AByLastSeen: Boolean);
var
  LKeys: array of string;
  I, N: Integer;
  C: TClient;
begin
  { collected first: deleting moves entries within the map }
  SetLength(LKeys, FClients.Count);
  N := 0;
  for I := 0 to FClients.Capacity - 1 do
    if FClients.Used(I) then
    begin
      C := TClient(FClients.ValueAt(I));
      if C.Queued or C.InFlight then
        Continue;
      { by last seen: seen at or before ALimit; else idle: unseen for more than ALimit seconds at FPurgeNow }
      if (AByLastSeen and (C.LastSeen <= ALimit)) or (not AByLastSeen and (FPurgeNow - C.LastSeen > ALimit)) then
      begin
        LKeys[N] := FClients.KeyAt(I);
        Inc(N);
      end;
    end;
  for I := 0 to N - 1 do
    FClients.Delete(LKeys[I]);
end;

function TBanEngine.GetClient(const E: TAccessEntry; ANow: Int64): TClient;
begin
  Result := TClient(FClients.Get(E.IpText));
  if Result <> nil then
    Exit;
  if FClients.Count >= FCfg.MaxClients then
  begin
    Purge(ANow);
    if FClients.Count >= FCfg.MaxClients then
      { still full (a flood of new addresses): drop the oldest tenth in one pass,
        so the next inserts don't each scan the whole table }
      EvictOldest(Max(1, FClients.Count div 10));
  end;
  Result := TClient.Create;
  if FDigest <> nil then
    FDigest.NewClient;
  Result.IpText := E.IpText;
  Result.Ip := E.Ip;
  FClients.Put(E.IpText, Result);
end;

function TBanEngine.DigestReport(const AFiles: string): string;
begin
  if FDigest = nil then
    Exit('');
  Result := FDigest.Report(FCfg.DigestTokens, FCfg.Site, AFiles);
end;

procedure TBanEngine.Feed(const ALine: string; ATruth: Integer; const ACategory: string; ALayout: TObject);
var
  E: TAccessEntry;
  C: TClient;
  LNow: Int64;
  LTags: TStringList;
  LScore, LAgentScore, I, LDist: Integer;
  LSummary, LModelLine, LPath, LNear: string;
  LEval: TEvalClient;
begin
  { W3C directives (#Software, #Date, #Version); #Fields is the tailer's }
  if (ALine <> '') and (ALine[1] = '#') then
    Exit;
  Inc(Stats.Lines);
  if not ParseLogLine(ALine, TW3CLayout(ALayout), E) then
  begin
    if FCfg.Verbose then
      Log('unparsed: ' + Copy(ALine, 1, 200));
    Exit;
  end;
  Inc(Stats.Parsed);
  { behind Cloudflare without mod_remoteip, the log has its addresses, not the visitors' }
  if (FProxySeen < 2000) and (FCfg.Behind = '') then
  begin
    Inc(FProxySeen);
    if InCidrList(FCloudflareNets, E.Ip) then
      Inc(FProxyHits);
    if (FProxySeen = 2000) and (FProxyHits * 10 >= FProxySeen * 3) then
      Log(Format('WARNING: %d of the first %d requests come from Cloudflare''s addresses: this site is ' +
        'behind Cloudflare and the log has its addresses, not the visitors''. Banning one blocks many ' +
        'visitors and no attacker. Log the real address (mod_remoteip with CF-Connecting-IP) and set ' +
        'behind = cloudflare, or [cloudflare] to ban at its edge (README, "Behind Cloudflare")',
        [FProxyHits, FProxySeen]));
  end;
  if InCidrList(FCfg.IgnoreIp, E.Ip) then
  begin
    Inc(Stats.Ignored);
    Exit;
  end;
  { replaying a file (--test) runs on the log's clock, live on the wall clock }
  if FCfg.TestMode and (E.Epoch > 0) then
    LNow := E.Epoch
  else
    LNow := UnixNow;
  LEval := nil;
  if ATruth <> CTruthUnknown then
  begin
    I := FEvalClients.IndexOf(E.IpText);
    if I < 0 then
    begin
      LEval := TEvalClient.Create;
      LEval.Category := ACategory;
      FEvalClients.AddObject(E.IpText, LEval);
    end
    else
      LEval := TEvalClient(FEvalClients.Objects[I]);
    if (ATruth = CTruthAttack) and not LEval.Attack then
    begin
      LEval.Attack := True;
      LEval.Category := ACategory;
      LEval.FirstAttack := LNow;
    end;
    if not IsBanned(E.IpText) then
    begin
      Inc(LEval.Requests);
      if ATruth = CTruthAttack then
        Inc(LEval.AttackRequests);
    end;
  end;
  FLastNow := LNow;
  if FQueue.Count > 0 then
    Inc(FLinesSinceFlush);
  if IsBanned(E.IpText) then
  begin
    { already banned: a connection that was open before the ban }
    if ATruth <> CTruthUnknown then
      Inc(FEvalAfterBan[ATruth]);
    if FDigest <> nil then
      FDigest.AfterBan(E.IpText);
    Exit;
  end;
  C := GetClient(E, LNow);
  C.LastSeen := LNow;
  if C.Agent = '' then
    C.Agent := E.Agent;
  LModelLine := CompactSummary(E, C.Agent);
  LTags := TStringList.Create;
  try
    LTags.Duplicates := dupIgnore;
    LScore := FSigs.Score(E, LTags, LAgentScore);
    (* a signed-in user's own admin pages are not a probe. Login forms answer a
       failed attempt with the form again (200) and a successful one with a
       redirect (WordPress: 302 to /wp-admin/): a password guesser collects 200s,
       the site's owner gets a 302. After that, the site-dependent login and CMS
       tags (weight 3) stop counting for this client; hard rules still do *)
    if C.LoggedIn then
      for I := LTags.Count - 1 downto 0 do
        if (LTags[I] = 'wordpress') or (LTags[I] = 'login-probe') then
        begin
          Dec(LScore, 3);
          LTags.Delete(I);
        end;
    if (E.Method = 'POST') and (E.Status >= 301) and (E.Status <= 303) and
       ((Pos('login', LowerCase(E.Decoded)) > 0) or (Pos('signin', LowerCase(E.Decoded)) > 0)) then
      C.LoggedIn := True;
    if FBad <> nil then
    begin
      { a known-bad path: a probe when it is not there, the decider's call when it is }
      LPath := NormalizePath(E.Decoded);
      if FBad.IsExact(LPath) then
      begin
        if E.Status >= 400 then
        begin
          Inc(LScore, 6);
          LTags.Add('known-bad-path');
        end
        else if Pos('.', LPath) > 0 then
        begin
          { served: a file that should not exist here (/phpinfo.php, /.env, /backup.zip).
            A plain route that is served (/search, /download) is the site's own page:
            on the LogarX shop those were 242 benign requests against 66 attacks }
          Inc(LScore, 3);
          LTags.Add('known-bad-path-served');
        end;
      end
      else if (E.Status >= 400) and (E.Status < 500) then
      begin
        LNear := FBad.Near(LPath, LDist);
        if LNear <> '' then
        begin
          Inc(LScore, 3);
          LTags.Add('near-known-bad');
          if FCfg.Verbose then
            Log(Format('%s %s is %d edit(s) from %s', [E.IpText, LPath, LDist, LNear]));
        end;
      end;
    end;
    if (FCfg.Flood4xx > 0) and (E.Status >= 400) and (E.Status < 500) then
    begin
      if LNow - C.FloodStart > FCfg.FindTime then
      begin
        C.FloodStart := LNow;
        C.FloodCount := 0;
      end;
      Inc(C.FloodCount);
      if C.FloodCount = FCfg.Flood4xx then
      begin
        Inc(LScore, 6);
        LTags.Add('4xx-flood');
      end;
    end;
    { many different missing paths in a minute: someone walking a word list, whatever
      the paths are (WordPress plugins, files no list has). Weak on its own (a link
      checker can do it too): it brings the client to the decider with that context }
    if (FCfg.Scan404 > 0) and (E.Status = 404) then
    begin
      if LNow - C.ScanStart > FCfg.ScanWindow then
      begin
        C.ScanStart := LNow;
        C.ScanPaths.Clear;
      end;
      if C.ScanPaths.Count < 1000 then
        C.ScanPaths.Add(NormalizePath(E.Decoded));
      if C.ScanPaths.Count >= FCfg.Scan404 then
      begin
        Inc(LScore, 3);
        LTags.Add('path-scan');
      end;
    end;
    (* a missing file that is code, configuration, data or a backup: suspicious
       alone (the decider sees it), a strike once a client has asked for several
       within the hour. That is a scanner pacing itself between page views, which
       the one-minute path-scan window and the known-bad list both miss *)
    if (FCfg.ProbeFiles > 0) and (E.Status >= 400) and (E.Status < 500) then
    begin
      if FBad = nil then
        LPath := NormalizePath(E.Decoded);   { else the known-bad check already did }
      if IsFileProbe(LPath) then
      begin
        if LNow - C.ProbeStart > FCfg.ProbeWindow then
        begin
          C.ProbeStart := LNow;
          C.ProbePaths.Clear;
        end;
        if C.ProbePaths.Count < 1000 then
          C.ProbePaths.Add(LPath);
        if LTags.IndexOf('known-bad-path') < 0 then
        begin
          Inc(LScore, 3);
          LTags.Add('file-probe');
        end;
        if C.ProbePaths.Count >= FCfg.ProbeFiles then
        begin
          Inc(LScore, 3);
          LTags.Add('file-scan');
        end;
      end;
    end;
    { before Judge: a ban it leads to finds the client's record with its requests }
    if FDigest <> nil then
    begin
      FDigest.Add(E.IpText, C.Agent, LNow, LModelLine, LTags.CommaText, LScore,
        LScore >= FCfg.SuspiciousScore, C.Recent);
      if (LScore < FCfg.SuspiciousScore) and (E.Status >= 400) and (E.Status < 500) then
        FDigest.AddMiss(E.IpText, NormalizePath(E.Decoded), E.Status);
    end;
    if LScore >= FCfg.SuspiciousScore then
    begin
      Inc(Stats.Suspicious);
      { the log's line, only for the lines that are logged }
      LSummary := EntrySummary(E);
      (* flagged for its user agent alone (curl, Go-http-client, python-requests...)
         and answered: who it says it is, not what it asked for. An uptime monitor
         fetching / every five minutes looks like this, and a model that judges each
         look on its own can strike it again and again *)
      Judge(C, LSummary, LModelLine, LTags.CommaText, LScore, ATruth, ACategory, LNow,
        (LScore - LAgentScore <= 0) and (E.Status < 400));
      if (LScore >= FCfg.RulesMinScore) and not IsBanned(C.IpText) then
        ProbeHit(C, LNow, LTags.CommaText + ', score ' + IntToStr(LScore));
    end
    else
      { not flagged: neither rules nor model strike }
      CountEval(ATruth, ACategory, False, False);
  finally
    LTags.Free;
  end;
  C.Recent.Add(LModelLine);
  while C.Recent.Count > FCfg.ContextLines do
    C.Recent.Delete(0);
  MaybeFlush(LNow);
end;

function TBanEngine.IsBanned(const AIp: string): Boolean;
var
  I: Integer;
begin
  I := FBans.IndexOf(AIp);
  Result := (I >= 0) and TBanRecord(FBans.Objects[I]).Active;
end;

function TBanEngine.VerdictReusable(C: TClient; const ATags: string; ANow: Int64): Boolean;
var
  LTags: TStringList;
  LTag: string;
begin
  Result := False;
  if (C.VerdictAt = 0) or C.Queued or C.InFlight then
    Exit;
  (* only a pass is reused. A strike is decided on the latest evidence: reusing
     one let a single early verdict count as all maxretry strikes (a site owner
     judged on its first two login requests, p=0.80, was banned when it opened
     /wp-admin/ a few seconds later) *)
  if C.VerdictMal >= FCfg.Threshold then
    Exit;
  if ANow - C.VerdictAt < FCfg.CacheSecs then
    Exit(True);
  (* a pass, for longer: an uptime monitor flagged for its user agent every five
     minutes need not be asked every five minutes. Not if the client does
     something new (a tag the decider has not seen from it), nor once it has
     sent as many flagged requests again as were judged (at least 3): a password
     guesser that looked harmless after two posts is asked again with more *)
  if (ANow - C.VerdictAt >= FCfg.CachePassSecs) or (C.SinceVerdict >= Max(3, C.JudgedCount)) then
    Exit;
  LTags := TStringList.Create;
  try
    LTags.CommaText := ATags;
    for LTag in LTags do
      if C.JudgedTags.IndexOf(LTag) < 0 then
        Exit;
  finally
    LTags.Free;
  end;
  Result := True;
end;

procedure TBanEngine.Judge(C: TClient; const ASummary, AModelText, ATags: string; AScore, ATruth: Integer;
  const ACategory: string; ANow: Int64; AAgentOnly: Boolean);
var
  LLine: TPendingLine;
  LTag: string;
  LTagList: TStringList;
begin
  if FDecider = nil then
  begin
    Decide(C, ASummary, ATags, AScore, ATruth, ACategory, -1, '', 'rules', ANow);
    Exit;
  end;
  { the model never overrides a hard rule, and is not asked about one }
  if (FCfg.OverrideScore > 0) and (AScore >= FCfg.OverrideScore) then
  begin
    Inc(Stats.HardRules);
    Decide(C, ASummary, ATags, AScore, ATruth, ACategory, -1, '', 'hard rule', ANow);
    Exit;
  end;
  if VerdictReusable(C, ATags, ANow) then
  begin
    Inc(C.SinceVerdict);
    Decide(C, ASummary, ATags, AScore, ATruth, ACategory, C.VerdictMal, C.VerdictIntent,
      FCfg.Mode + ' (cached)', ANow, AAgentOnly);
    Exit;
  end;
  { the next batch decides }
  if not C.Queued then
  begin
    C.Queued := True;
    C.PendingSince := ANow;
    FQueue.Add(C);
  end;
  LLine := TPendingLine.Create;
  LLine.Summary := ASummary;
  LLine.ModelText := AModelText;
  LLine.Tags := ATags;
  LLine.Score := AScore;
  LLine.Truth := ATruth;
  LLine.Category := ACategory;
  LLine.AgentOnly := AAgentOnly;
  C.Pending.Add(LLine);
  LTagList := TStringList.Create;
  try
    LTagList.CommaText := ATags;
    for LTag in LTagList do
      if C.PendingTags.IndexOf(LTag) < 0 then
        C.PendingTags.Add(LTag);
  finally
    LTagList.Free;
  end;
  if FCfg.Verbose then
    Log(Format('%s queued (%d in batch) score=%d [%s]: %s', [C.IpText, FQueue.Count, AScore,
      ATags, Copy(ASummary, 1, 300)]));
end;

procedure TBanEngine.Count(var AConf: TConfusion; ATruth: Integer; AStrike: Boolean);
begin
  if ATruth = CTruthAttack then
  begin
    if AStrike then
      Inc(AConf.TP)
    else
      Inc(AConf.FN);
  end
  else if ATruth = CTruthBenign then
  begin
    if AStrike then
      Inc(AConf.FP)
    else
      Inc(AConf.TN);
  end;
end;

procedure TBanEngine.CountEval(ATruth: Integer; const ACategory: string; ARulesStrike, ALiveStrike: Boolean);
var
  I: Integer;
  LCat: TEvalCategory;
begin
  if ATruth = CTruthUnknown then
    Exit;
  Count(FEvalRules, ATruth, ARulesStrike);
  Count(FEvalLive, ATruth, ALiveStrike);
  if ACategory = '' then
    Exit;
  I := FEvalCats.IndexOf(ACategory);
  if I < 0 then
  begin
    LCat := TEvalCategory.Create;
    FEvalCats.AddObject(ACategory, LCat);
  end
  else
    LCat := TEvalCategory(FEvalCats.Objects[I]);
  Count(LCat.Rules, ATruth, ARulesStrike);
  Count(LCat.Live, ATruth, ALiveStrike);
end;

procedure TBanEngine.Decide(C: TClient; const ASummary, ATags: string; AScore, ATruth: Integer;
  const ACategory: string; AMal: Double; const AIntent, AHow: string; ANow: Int64; AAgentOnly: Boolean);
var
  LRulesStrike, LRulesInstant, LModelStrike, LModelInstant, LReview, LStrike, LInstant: Boolean;
  LVerdict, LModel, LReason, LAgentNote: string;
begin
  LAgentNote := '';
  LRulesStrike := AScore >= FCfg.RulesMinScore;
  LRulesInstant := AScore >= FCfg.RulesInstantScore;
  LModelStrike := (AMal >= 0) and (AMal >= FCfg.Threshold);
  LModelInstant := (AMal >= 0) and (AMal >= FCfg.InstantThreshold);
  LReview := (AMal >= 0) and not LModelStrike and (FCfg.ReviewThreshold > 0) and (AMal >= FCfg.ReviewThreshold);
  if (AMal < 0) or FCfg.Shadow then
  begin
    LStrike := LRulesStrike;
    LInstant := LRulesInstant;
  end
  else
  begin
    LStrike := LModelStrike;
    LInstant := LModelInstant;
    (* one verdict covers all the requests of a batch, but counts as at most
       maxretry - 1 strikes: a ban below instant_threshold needs at least two
       looks. A site owner judged on its first login requests is not banned by
       that one look *)
    if LStrike and not LInstant and (FStrikeCap = 0) then
      LStrike := False
    else if LStrike and (FStrikeCap > 0) then
      Dec(FStrikeCap);
    (* the model alone does not strike a request with nothing in it but the
       client's user agent, answered below 400: at most REVIEW. A user agent is
       an identity, not an act, and an answered request is not a probe. A
       scanner agent is a hard rule (never asked about), and whatever probes
       (a 4xx, a login, a known path) carries its own evidence *)
    if AAgentOnly and (LStrike or LInstant) then
    begin
      LStrike := False;
      LInstant := False;
      LReview := FCfg.ReviewThreshold > 0;
      LAgentNote := ' (user agent only: no strike)';
    end;
  end;
  CountEval(ATruth, ACategory, LRulesStrike, LStrike);

  if LInstant then
    LVerdict := 'BAN'
  else if LStrike then
    LVerdict := Format('strike %d/%d', [LiveStrikes(C, ANow) + 1, FCfg.MaxRetry])
  else if LReview and not FCfg.Shadow then
    LVerdict := 'REVIEW'
  else
    LVerdict := 'pass';
  if LReview then
    Inc(Stats.Reviews);
  LModel := '';
  if AMal >= 0 then
  begin
    LModel := Format(' p=%.2f%s%s', [AMal, BoolToStr(AIntent <> '', ' intent=' + AIntent, ''), LAgentNote]);
    if FCfg.Shadow then
    begin
      if LModelInstant then
        LModel := LModel + ' (shadow: model says BAN)'
      else if LModelStrike then
        LModel := LModel + ' (shadow: model says strike)'
      else if LReview then
        LModel := LModel + ' (shadow: model says REVIEW)'
      else
        LModel := LModel + ' (shadow: model says pass)';
    end;
  end;
  if FCfg.Verbose or FCfg.TestMode or LStrike or LReview or (FCfg.Shadow and (LModelStrike <> LStrike)) then
    Log(Format('%s %s score=%d [%s]%s via %s: %s', [C.IpText, LVerdict, AScore, ATags, LModel, AHow,
      Copy(ASummary, 1, 300)]));
  if LStrike then
  begin
    if (AMal >= 0) and not FCfg.Shadow then
      LReason := Format('%s, p=%.2f%s', [ATags, AMal, BoolToStr(AIntent <> '', ' ' + AIntent, '')])
    else
      LReason := Format('%s, score %d', [ATags, AScore]);
    AddStrike(C, ANow, LInstant, LReason);
  end;
end;

procedure TBanEngine.MaybeFlush(ANow: Int64);
begin
  if FQueue.Count = 0 then
    Exit;
  if (FQueue.Count >= FCfg.BatchClients) or (FLinesSinceFlush >= FCfg.BatchLines) or
     (ANow - TClient(FQueue[0]).PendingSince >= FCfg.BatchInterval) then
    Flush(ANow);
end;

procedure TBanEngine.Flush(ANow: Int64);
var
  LJob: TDecideJob;
  LItem: TJevItem;
  C: TClient;
  J: Integer;
begin
  while FQueue.Count > 0 do
  begin
    LJob := TDecideJob.Create;
    while (FQueue.Count > 0) and (LJob.Clients.Count < FCfg.BatchClients) do
    begin
      C := TClient(FQueue[0]);
      FQueue.Delete(0);
      LJob.Clients.Add(C);
      LItem := TJevItem.Create;
      LItem.Ip := C.IpText;
      LItem.Agent := C.Agent;
      LItem.Hits := C.PendingTags.CommaText;
      { the model sees the latest flagged requests; all of them get its verdict }
      for J := Max(0, C.Pending.Count - 2 * FCfg.ContextLines) to C.Pending.Count - 1 do
        LItem.Flagged.Add(TPendingLine(C.Pending[J]).ModelText);
      for J := 0 to C.Recent.Count - 1 do
        if LItem.Flagged.IndexOf(C.Recent[J]) < 0 then
          LItem.Earlier.Add(C.Recent[J]);
      LJob.Items.Add(LItem);
      { the job takes the client's pending requests }
      LJob.Lines.Add(C.Pending);
      C.Pending := nil;   { the job owns them now; a new list when the next one comes }
      C.PendingTags.Clear;
      C.Queued := False;
    end;

    if ANow div 60 <> FMinute then
    begin
      FMinute := ANow div 60;
      FMinuteCalls := 0;
    end;
    if FMinuteCalls >= FCfg.MaxPerMinute then
    begin
      LJob.Error := 'rate limit';
      ApplyJob(LJob, ANow);
      Continue;
    end;
    (* backpressure: a local model on a CPU takes minutes per batch, and a large
       attack queues batches far faster. Past the backlog the rules decide, as
       past the rate limit, instead of clients waiting hours for a verdict
       (held in memory, unevictable, their new lines held with them) *)
    if (FWorker <> nil) and (FCfg.DeciderBacklog > 0) and (FWorker.Busy >= FCfg.DeciderBacklog) then
    begin
      LJob.Error := 'busy';
      ApplyJob(LJob, ANow);
      Continue;
    end;
    Inc(FMinuteCalls);
    Inc(Stats.DeciderCalls);
    Inc(Stats.DeciderClients, LJob.Items.Count);
    if FWorker <> nil then
    begin
      for J := 0 to LJob.Clients.Count - 1 do
        TClient(LJob.Clients[J]).InFlight := True;
      FWorker.Submit(LJob);
    end
    else
    begin
      LJob.Ok := FDecider.Decide(LJob.Items, LJob.Error, LJob.Ms);
      ApplyJob(LJob, ANow);
    end;
  end;
  FLinesSinceFlush := 0;
end;

procedure TBanEngine.ApplyJob(AJob: TDecideJob; ANow: Int64);
var
  LItem: TJevItem;
  LLine: TPendingLine;
  LLines: TFPObjectList;
  C: TClient;
  I, J: Integer;
  LHow: string;
begin
  try
    if AJob.Error = 'rate limit' then
      LHow := 'rules (decider rate limit)'
    else if AJob.Error = 'busy' then
    begin
      LHow := 'rules (decider backlog full)';
      Inc(Stats.DeciderBusy);
      Inc(FBusySinceLog);
      if UnixNow - FLastBusyLog >= 60 then
      begin
        Log(Format('decider busy: %d batch(es) decided by the rules since the last report (decider_backlog = %d)',
          [FBusySinceLog, FCfg.DeciderBacklog]));
        FLastBusyLog := UnixNow;
        FBusySinceLog := 0;
      end;
    end
    else if AJob.Ok then
      LHow := Format('%s batch of %d, %dms', [FCfg.Mode, AJob.Items.Count, AJob.Ms])
    else
    begin
      Inc(Stats.DeciderErrors);
      Inc(FErrsSinceLog);
      if UnixNow - FLastErrLog >= 60 then
      begin
        Log(Format('decider error (%d since last report): %s', [FErrsSinceLog, AJob.Error]));
        FLastErrLog := UnixNow;
        FErrsSinceLog := 0;
      end;
      if FCfg.OnError = 'rules' then
        LHow := 'rules (decider unavailable)'
      else
        LHow := 'skipped (decider unavailable)';
    end;

    for I := 0 to AJob.Clients.Count - 1 do
    begin
      C := TClient(AJob.Clients[I]);
      LItem := TJevItem(AJob.Items[I]);
      LLines := TFPObjectList(AJob.Lines[I]);
      C.InFlight := False;
      if AJob.Ok then
      begin
        C.VerdictAt := ANow;
        C.VerdictMal := LItem.Malicious;
        C.VerdictIntent := LItem.Intent;
        C.JudgedTags.CommaText := C.JudgedTags.CommaText + ',' + LItem.Hits;
        Inc(C.JudgedCount, LLines.Count);
        C.SinceVerdict := 0;
      end;
      FStrikeCap := Max(1, FCfg.MaxRetry - 1);
      for J := 0 to LLines.Count - 1 do
      begin
        LLine := TPendingLine(LLines[J]);
        if IsBanned(C.IpText) then
        begin
          if LLine.Truth <> CTruthUnknown then
            Inc(FEvalAfterBan[LLine.Truth]);
          Continue;
        end;
        if AJob.Ok then
          Decide(C, LLine.Summary, LLine.Tags, LLine.Score, LLine.Truth, LLine.Category, LItem.Malicious,
            LItem.Intent, LHow, ANow, LLine.AgentOnly)
        else if (AJob.Error = 'rate limit') or (FCfg.OnError = 'rules') then
          Decide(C, LLine.Summary, LLine.Tags, LLine.Score, LLine.Truth, LLine.Category, -1, '', LHow, ANow, LLine.AgentOnly)
        else
        begin
          CountEval(LLine.Truth, LLine.Category, LLine.Score >= FCfg.RulesMinScore, False);
          if FCfg.Verbose or FCfg.TestMode then
            Log(Format('%s pass [%s] via %s: %s', [C.IpText, LLine.Tags, LHow, Copy(LLine.Summary, 1, 300)]));
        end;
      end;
      { requests that came in while the batch was out: the fresh verdict covers them }
      if AJob.Ok and C.Queued then
      begin
        for J := 0 to C.Pending.Count - 1 do
        begin
          LLine := TPendingLine(C.Pending[J]);
          if IsBanned(C.IpText) then
          begin
            if LLine.Truth <> CTruthUnknown then
              Inc(FEvalAfterBan[LLine.Truth]);
            Continue;
          end;
          Decide(C, LLine.Summary, LLine.Tags, LLine.Score, LLine.Truth, LLine.Category, LItem.Malicious,
            LItem.Intent, FCfg.Mode + ' (verdict of the batch in flight)', ANow, LLine.AgentOnly);
        end;
        C.Pending.Clear;
        C.PendingTags.Clear;
        C.Queued := False;
        FQueue.Remove(C);
      end;
      FStrikeCap := -1;
    end;
  finally
    AJob.Free;
  end;
end;

procedure TBanEngine.CollectResults;
var
  LJob: TDecideJob;
begin
  if FWorker = nil then
    Exit;
  repeat
    LJob := FWorker.Collect;
    if LJob <> nil then
      ApplyJob(LJob, UnixNow);
  until LJob = nil;
end;

procedure TBanEngine.InitDecider;
var
  LJev: TJevClient;
  LLocal: TLocalJudge;
  LInfo: TLocalModelInfo;
  LPath: string;
begin
  if FCfg.Mode = 'jev' then
  begin
    LJev := TJevClient.Create;
    LJev.Url := FCfg.JevUrl;
    LJev.ApiKey := FCfg.JevKey;
    LJev.Model := FCfg.JevModel;
    LJev.Site := FCfg.Site;
    LJev.Question := FCfg.Question;
    LJev.TimeoutMs := FCfg.TimeoutMs;
    LJev.AskIntent := FCfg.AskIntent;
    LJev.Wire := FCfg.JevWire;
    FDecider := LJev;
  end
  else if FCfg.Mode = 'local' then
  try
    LlamaCheckArch;   { before the download: a 32-bit build must not fetch 5.6 GB it cannot use }
    LPath := EnsureLocalModel(FCfg.LocalModel, FCfg.ModelDir, Log);
    Log('loading ' + LPath);
    LLocal := TLocalJudge.Create(LPath, FCfg.LlamaLibDir, FCfg.Threads, FCfg.GpuLayers, FCfg.CtxTokens);
    LLocal.Site := FCfg.Site;
    LLocal.Question := FCfg.Question;
    LLocal.AskIntent := FCfg.AskIntent;
    { the calibration of the model's family, unless the config sets its own }
    if not FindLocalModel(FCfg.LocalModel, LInfo) then
      FindLocalModel('flash-9b', LInfo);
    LLocal.T := IfThen(FCfg.ReadoutT > 0, FCfg.ReadoutT, LInfo.T);
    LLocal.NoulT := IfThen(FCfg.NoulT > 0, FCfg.NoulT, LInfo.NoulT);
    if IsNan(FCfg.NoulBias) then
      LLocal.NoulBias := LInfo.NoulBias
    else
      LLocal.NoulBias := FCfg.NoulBias;
    FDecider := LLocal;
  except
    on E: Exception do
      Log(Format('local model unavailable, the signatures decide instead: %s', [E.Message]));
  end;
  { the live daemon asks on a worker thread; --test and --eval inline }
  if (FDecider <> nil) and not FCfg.TestMode then
    FWorker := TDeciderWorker.Create(FDecider);
end;

function TBanEngine.Describe: string;
begin
  if FDecider <> nil then
    Result := FDecider.Describe
  else
    Result := 'rules';
end;

function Median(var A: array of Double): Double;
var
  I, J: Integer;
  T: Double;
begin
  if Length(A) = 0 then
    Exit(0);
  for I := 1 to High(A) do
  begin
    T := A[I];
    J := I - 1;
    while (J >= 0) and (A[J] > T) do
    begin
      A[J + 1] := A[J];
      Dec(J);
    end;
    A[J + 1] := T;
  end;
  if Length(A) mod 2 = 1 then
    Result := A[High(A) div 2]
  else
    Result := (A[Length(A) div 2 - 1] + A[Length(A) div 2]) / 2;
end;

procedure TBanEngine.EvalReport(const AJsonFile: string);

  function Pct(A, B: Int64): string;
  begin
    if B = 0 then
      Result := '   -  '
    else
      Result := Format('%5.1f%%', [100 * A / B]);
  end;

  function Ratio(A, B: Int64): Double;
  begin
    if B = 0 then
      Result := -1
    else
      Result := A / B;
  end;

  procedure Row(const AName: string; const C: TConfusion);
  begin
    WriteLn(Format('  %-26s %5d %5d %5d %5d   %s   %s', [AName, C.TP, C.FP, C.FN, C.TN,
      Pct(C.TP, C.TP + C.FP), Pct(C.TP, C.TP + C.FN)]));
  end;

  function ConfJson(const C: TConfusion): TJSONObject;
  begin
    Result := TJSONObject.Create(['tp', C.TP, 'fp', C.FP, 'fn', C.FN, 'tn', C.TN,
      'precision', Ratio(C.TP, C.TP + C.FP), 'recall', Ratio(C.TP, C.TP + C.FN)]);
  end;

var
  I, J, LAttack, LBenign, LAttackBanned, LBenignBanned, LCatClients, LCatBanned: Integer;
  LLeaked: Int64;
  LEval: TEvalClient;
  LCat: TEvalCategory;
  LLeakedEach, LSecs: array of Double;
  LRoot, LCats, LObj: TJSONObject;
  LText: TStringList;
  LLive: string;
begin
  LAttack := 0;
  LBenign := 0;
  LAttackBanned := 0;
  LBenignBanned := 0;
  LLeaked := 0;
  LLeakedEach := nil;
  LSecs := nil;
  for I := 0 to FEvalClients.Count - 1 do
  begin
    LEval := TEvalClient(FEvalClients.Objects[I]);
    if LEval.Attack then
    begin
      Inc(LAttack);
      Inc(LLeaked, LEval.AttackRequests);
      if LEval.BannedAt > 0 then
      begin
        Inc(LAttackBanned);
        SetLength(LLeakedEach, Length(LLeakedEach) + 1);
        LLeakedEach[High(LLeakedEach)] := LEval.AttackRequests;
        SetLength(LSecs, Length(LSecs) + 1);
        LSecs[High(LSecs)] := Max(0, LEval.BannedAt - LEval.FirstAttack);
      end;
    end
    else
    begin
      Inc(LBenign);
      if LEval.BannedAt > 0 then
        Inc(LBenignBanned);
    end;
  end;
  if FDecider <> nil then
    LLive := BoolToStr(FCfg.Shadow, 'live (shadow: rules)', 'live (hard rules+model)')
  else
    LLive := 'live (rules)';

  WriteLn;
  WriteLn('Strike decisions per labelled request (attack = positive):');
  WriteLn('                                TP    FP    FN    TN   precision  recall');
  Row('signatures only', FEvalRules);
  Row(LLive, FEvalLive);
  WriteLn(Format('  requests after the client was banned: %d attack (stopped), %d benign (lost)',
    [FEvalAfterBan[CTruthAttack], FEvalAfterBan[CTruthBenign]]));
  WriteLn(Format('Clients: %d of %d attackers banned; %d of %d benign clients banned (false bans)',
    [LAttackBanned, LAttack, LBenignBanned, LBenign]));
  WriteLn(Format('  attack requests that reached the server: %d; per banned attacker, median %.1f, ' +
    'median %.0f s from first attack to ban', [LLeaked, Median(LLeakedEach), Median(LSecs)]));
  if FEvalCats.Count > 0 then
  begin
    WriteLn('Per category (live):            clients banned   requests caught/flagged');
    for I := 0 to FEvalCats.Count - 1 do
    begin
      LCat := TEvalCategory(FEvalCats.Objects[I]);
      LCatClients := 0;
      LCatBanned := 0;
      for J := 0 to FEvalClients.Count - 1 do
        if TEvalClient(FEvalClients.Objects[J]).Category = FEvalCats[I] then
        begin
          Inc(LCatClients);
          Inc(LCatBanned, Ord(TEvalClient(FEvalClients.Objects[J]).BannedAt > 0));
        end;
      if LCat.Live.TP + LCat.Live.FN > 0 then
        WriteLn(Format('  %-28s %4d / %-4d     %d of %d attack requests', [FEvalCats[I], LCatBanned,
          LCatClients, LCat.Live.TP, LCat.Live.TP + LCat.Live.FN]))
      else
        WriteLn(Format('  %-28s %4d / %-4d     %d of %d benign requests struck', [FEvalCats[I], LCatBanned,
          LCatClients, LCat.Live.FP, LCat.Live.FP + LCat.Live.TN]));
    end;
  end;
  WriteLn(Format('Model: %d hard-rule decisions without it, %d requests to it for %d clients, %d REVIEW, ' +
    '%.1f s wall clock', [Stats.HardRules, Stats.DeciderCalls, Stats.DeciderClients, Stats.Reviews,
    (Now - FEvalStart) * 86400]));
  if (FDecider is TLocalJudge) and (TLocalJudge(FDecider).Prompts > 0) then
    with TLocalJudge(FDecider) do
      WriteLn(Format('  local model: %d prompts, %.0f tokens and %.1f s each on average (%.0f tokens/s)',
        [Prompts, PromptTokens / Prompts, PromptMs / Prompts / 1000, PromptTokens / Max(1, PromptMs) * 1000]));

  if AJsonFile = '' then
    Exit;
  LRoot := TJSONObject.Create;
  LText := TStringList.Create;
  try
    LRoot.Add('decider', Describe);
    LRoot.Add('shadow', FCfg.Shadow);
    LRoot.Add('lines', Stats.Lines);
    LRoot.Add('requests', TJSONObject.Create(['rules', ConfJson(FEvalRules), 'live', ConfJson(FEvalLive)]));
    LRoot.Add('after_ban', TJSONObject.Create(['attack', FEvalAfterBan[CTruthAttack],
      'benign', FEvalAfterBan[CTruthBenign]]));
    LRoot.Add('clients', TJSONObject.Create(['attack', LAttack, 'attack_banned', LAttackBanned,
      'benign', LBenign, 'benign_banned', LBenignBanned, 'leaked_attack_requests', LLeaked,
      'leaked_per_banned_attacker_median', Median(LLeakedEach), 'seconds_to_ban_median', Median(LSecs)]));
    LCats := TJSONObject.Create;
    for I := 0 to FEvalCats.Count - 1 do
    begin
      LCat := TEvalCategory(FEvalCats.Objects[I]);
      LCatClients := 0;
      LCatBanned := 0;
      for J := 0 to FEvalClients.Count - 1 do
        if TEvalClient(FEvalClients.Objects[J]).Category = FEvalCats[I] then
        begin
          Inc(LCatClients);
          Inc(LCatBanned, Ord(TEvalClient(FEvalClients.Objects[J]).BannedAt > 0));
        end;
      LObj := TJSONObject.Create(['clients', LCatClients, 'banned', LCatBanned,
        'rules', ConfJson(LCat.Rules), 'live', ConfJson(LCat.Live)]);
      LCats.Add(FEvalCats[I], LObj);
    end;
    LRoot.Add('categories', LCats);
    LObj := TJSONObject.Create(['hard_rule_decisions', Stats.HardRules, 'requests', Stats.DeciderCalls,
      'clients', Stats.DeciderClients, 'errors', Stats.DeciderErrors, 'busy', Stats.DeciderBusy, 'reviews', Stats.Reviews,
      'wall_seconds', (Now - FEvalStart) * 86400]);
    if FDecider is TLocalJudge then
      with TLocalJudge(FDecider) do
      begin
        LObj.Add('prompts', Prompts);
        LObj.Add('prompt_tokens', PromptTokens);
        LObj.Add('prompt_ms', PromptMs);
      end;
    LRoot.Add('model', LObj);
    LText.Text := LRoot.FormatJSON;
    SaveLines(LText, AJsonFile);
  finally
    LText.Free;
    LRoot.Free;
  end;
end;

procedure TBanEngine.FlushAll;
begin
  if FQueue.Count > 0 then
    Flush(FLastNow);
end;

{ strikes still inside findtime: the ones AddStrike counts toward a ban }
function TBanEngine.LiveStrikes(C: TClient; ANow: Int64): Integer;
var
  I: Integer;
begin
  Result := 0;
  for I := 0 to High(C.Strikes) do
    if ANow - C.Strikes[I] < FCfg.FindTime then
      Inc(Result);
end;

procedure TBanEngine.AddStrike(C: TClient; ANow: Int64; AInstant: Boolean; const AReason: string);
var
  I, J: Integer;
begin
  Inc(Stats.Strikes);
  J := 0;
  for I := 0 to High(C.Strikes) do
    if ANow - C.Strikes[I] < FCfg.FindTime then
    begin
      C.Strikes[J] := C.Strikes[I];
      Inc(J);
    end;
  SetLength(C.Strikes, J + 1);
  C.Strikes[J] := ANow;
  if AInstant or (Length(C.Strikes) >= FCfg.MaxRetry) then
    BanClient(C, AReason);
end;

procedure TBanEngine.ProbeHit(C: TClient; ANow: Int64; const AReason: string);
var
  I, J: Integer;
  LLong: TLongHits;
  LNet: TNetHeat;
  LKey: string;
  LIp: TIpAddr;
begin
  (* a slow scanner: one probe every 15-40 minutes never reaches maxretry within
     findtime, and its client state is forgotten in between; probes are
     remembered per address for longtime *)
  if FCfg.LongRetry > 0 then
  begin
    LLong := TLongHits(FLongHits.Get(C.IpText));
    if LLong = nil then
    begin
      LLong := TLongHits.Create;
      FLongHits.Put(C.IpText, LLong);
    end;
    J := 0;
    for I := 0 to High(LLong.Times) do
      if ANow - LLong.Times[I] < FCfg.LongTime then
      begin
        LLong.Times[J] := LLong.Times[I];
        Inc(J);
      end;
    SetLength(LLong.Times, J + 1);
    LLong.Times[J] := ANow;
    if Length(LLong.Times) >= FCfg.LongRetry then
    begin
      BanClient(C, Format('%s; %d probes in %ds', [AReason, Length(LLong.Times), FCfg.LongTime]));
      Exit;
    end;
  end;
  (* a scan spread over a subnet: each address probes twice and none reaches
     maxretry. Once subnet_retry addresses of one /24 (/64) have probed within
     findtime, the subnet is hot for findtime: those addresses, and any of its
     addresses that probes, are banned. Only addresses that probed are banned,
     never the subnet: it may be a NAT or a carrier *)
  if FCfg.SubnetRetry > 0 then
  begin
    LKey := SubnetKey(C.Ip);
    LNet := TNetHeat(FNets.Get(LKey));
    if LNet = nil then
    begin
      LNet := TNetHeat.Create;
      FNets.Put(LKey, LNet);
    end;
    for J := LNet.Ips.Count - 1 downto 0 do
      if ANow - PtrInt(LNet.Ips.Objects[J]) >= FCfg.FindTime then
        LNet.Ips.Delete(J);
    J := LNet.Ips.IndexOf(C.IpText);
    if J < 0 then
      LNet.Ips.AddObject(C.IpText, TObject(PtrInt(ANow)))
    else
      LNet.Ips.Objects[J] := TObject(PtrInt(ANow));
    if LNet.HotUntil > ANow then
      BanClient(C, Format('%s; subnet %s is scanning', [AReason, LKey]))
    else if LNet.Ips.Count >= FCfg.SubnetRetry then
    begin
      LNet.HotUntil := ANow + FCfg.FindTime;
      for J := 0 to LNet.Ips.Count - 1 do
        if ParseIp(LNet.Ips[J], LIp) and not IsBanned(LNet.Ips[J]) then
          BanAddress(LIp, Format('%s; %d addresses of %s probing', [AReason, LNet.Ips.Count, LKey]));
    end;
  end;
end;

procedure TBanEngine.BanClient(C: TClient; const AReason: string);
begin
  BanAddress(C.Ip, AReason);
  SetLength(C.Strikes, 0);
end;

procedure TBanEngine.BanAddress(const AIp: TIpAddr; const AReason: string);
var
  I: Integer;
  B: TBanRecord;
  LSecs, LNow: Int64;
  LText: string;
begin
  LText := IpToStr(AIp);
  I := FBans.IndexOf(LText);
  if I >= 0 then
    B := TBanRecord(FBans.Objects[I])
  else
  begin
    B := TBanRecord.Create;
    B.Ip := AIp;
    B.IpText := LText;
    FBans.AddObject(LText, B);
  end;
  if B.Active then
    Exit;
  LSecs := FCfg.BanTime;
  if FCfg.BanIncrement and (B.Count > 0) then
    LSecs := Min(FCfg.BanMax, Round(FCfg.BanTime * Power(2, Min(B.Count, 30))));
  LNow := UnixNow;
  Inc(B.Count);
  B.Active := True;
  B.Since := LNow;
  B.Expires := LNow + LSecs;
  B.Reason := AReason;
  Inc(Stats.Bans);
  I := FEvalClients.IndexOf(B.IpText);
  if (I >= 0) and (TEvalClient(FEvalClients.Objects[I]).BannedAt = 0) then
    TEvalClient(FEvalClients.Objects[I]).BannedAt := Max(FLastNow, 1);
  { "Ban <ip>" is what a fail2ban filter on our logfile would match }
  Log(Format('Ban %s for %ds (ban #%d): %s', [B.IpText, LSecs, B.Count, AReason]));
  if FDigest <> nil then
    FDigest.Banned(B.IpText, AReason);
  if not FCfg.TestMode then
  begin
    { the firewall call runs on the action worker; the state is saved by Tick,
      at most once a second (rewriting it per ban was quadratic in a storm) }
    ActionBan(B.Ip, LSecs);
    FDirty := True;
  end;
end;

procedure TBanEngine.Purge(ANow: Int64);
var
  I, N: Integer;
  LKeys: array of string;
  B: TBanRecord;
  LIdle: Int64;
  J: Integer;
  LFresh: Boolean;
begin
  LIdle := Max(FCfg.FindTime, FCfg.CacheSecs);
  FPurgeNow := ANow;
  DropClients(LIdle, False);
  { collected first: deleting moves entries within a map }
  N := 0;
  SetLength(LKeys, FLongHits.Count + FNets.Count);
  for I := 0 to FLongHits.Capacity - 1 do
    if FLongHits.Used(I) then
      with TLongHits(FLongHits.ValueAt(I)) do
        if (Length(Times) = 0) or (ANow - Times[High(Times)] >= FCfg.LongTime) then
        begin
          LKeys[N] := FLongHits.KeyAt(I);
          Inc(N);
        end;
  for I := 0 to N - 1 do
    FLongHits.Delete(LKeys[I]);
  N := 0;
  for I := 0 to FNets.Capacity - 1 do
    if FNets.Used(I) then
      with TNetHeat(FNets.ValueAt(I)) do
      begin
        LFresh := False;
        for J := 0 to Ips.Count - 1 do
          LFresh := LFresh or (ANow - PtrInt(Ips.Objects[J]) < FCfg.FindTime);
        if (HotUntil <= ANow) and not LFresh then
        begin
          LKeys[N] := FNets.KeyAt(I);
          Inc(N);
        end;
      end;
  for I := 0 to N - 1 do
    FNets.Delete(LKeys[I]);
  { an expired ban is remembered for bantime.increment until maxtime passes }
  for I := FBans.Count - 1 downto 0 do
  begin
    B := TBanRecord(FBans.Objects[I]);
    if not B.Active and (ANow - B.Expires > FCfg.BanMax) then
    begin
      FBans.Delete(I);
      FDirty := True;
    end;
  end;
  FLastPurge := ANow;
end;

procedure TBanEngine.Tick;
var
  I: Integer;
  B: TBanRecord;
  LNow: Int64;
begin
  if FCfg.TestMode then
    Exit;
  LNow := UnixNow;
  CollectResults;
  MaybeFlush(LNow);
  for I := 0 to FBans.Count - 1 do
  begin
    B := TBanRecord(FBans.Objects[I]);
    if B.Active and (B.Expires <= LNow) then
    begin
      B.Active := False;
      Inc(Stats.Unbans);
      Log(Format('Unban %s', [B.IpText]));
      ActionUnban(B.Ip);
      FDirty := True;
    end;
  end;
  if LNow - FLastPurge >= 60 then
    Purge(LNow);
  if FDirty and (GetTickCount64 - FLastSave >= 1000) then
  begin
    SaveState;
    FLastSave := GetTickCount64;
  end;
end;

procedure TBanEngine.LoadState;
var
  LData: TJSONData;
  LArr: TJSONArray;
  LObj: TJSONObject;
  LText: TStringList;
  B: TBanRecord;
  LIp: TIpAddr;
  I: Integer;
begin
  if not FileExists(FCfg.StateFile) then
    Exit;
  LText := TStringList.Create;
  try
    LoadLines(LText, FCfg.StateFile);
    try
      LData := GetJSON(LText.Text);
    except
      on E: Exception do
      begin
        Log(Format('state file %s unreadable (%s); starting with no bans', [FCfg.StateFile, E.Message]));
        Exit;
      end;
    end;
  finally
    LText.Free;
  end;
  try
    if not (LData is TJSONObject) or not TJSONObject(LData).Find('bans', LArr) then
      Exit;
    for I := 0 to LArr.Count - 1 do
    begin
      if not (LArr[I] is TJSONObject) then
        Continue;
      LObj := TJSONObject(LArr[I]);
      if not ParseIp(LObj.Get('ip', ''), LIp) or (FBans.IndexOf(IpToStr(LIp)) >= 0) then
        Continue;
      B := TBanRecord.Create;
      B.Ip := LIp;
      B.IpText := IpToStr(LIp);
      B.Since := LObj.Get('since', Int64(0));
      B.Expires := LObj.Get('expires', Int64(0));
      B.Count := LObj.Get('count', 1);
      B.Active := LObj.Get('active', False);
      B.Reason := LObj.Get('reason', '');
      FBans.AddObject(B.IpText, B);
    end;
  finally
    LData.Free;
  end;
end;

procedure TBanEngine.SaveState;
var
  LRoot, LObj: TJSONObject;
  LArr: TJSONArray;
  B: TBanRecord;
  I: Integer;
  LText: TStringList;
  LTmp: string;
begin
  if FCfg.TestMode then
    Exit;
  LRoot := TJSONObject.Create;
  LText := TStringList.Create;
  try
    LRoot.Add('version', 1);
    LArr := TJSONArray.Create;
    for I := 0 to FBans.Count - 1 do
    begin
      B := TBanRecord(FBans.Objects[I]);
      LObj := TJSONObject.Create;
      LObj.Add('ip', B.IpText);
      LObj.Add('since', B.Since);
      LObj.Add('expires', B.Expires);
      LObj.Add('count', B.Count);
      LObj.Add('active', B.Active);
      LObj.Add('reason', B.Reason);
      LArr.Add(LObj);
    end;
    LRoot.Add('bans', LArr);
    LText.Text := LRoot.FormatJSON;
    try
      ForceDirectories(ExtractFileDir(ExpandFileName(FCfg.StateFile)));
      LTmp := FCfg.StateFile + '.tmp';
      SaveLines(LText, LTmp);
      if not RenameFile(LTmp, FCfg.StateFile) then
      begin
        DeleteFile(FCfg.StateFile);
        RenameFile(LTmp, FCfg.StateFile);
      end;
      FDirty := False;
    except
      on E: Exception do
        Log(Format('could not save %s: %s', [FCfg.StateFile, E.Message]));
    end;
  finally
    LText.Free;
    LRoot.Free;
  end;
end;

procedure TBanEngine.Start;
var
  I, LRestored: Integer;
  B: TBanRecord;
  LNow: Int64;
begin
  LoadState;
  FAction.Start;
  if not FCfg.TestMode then
    FActions := TActionWorker.Create(FAction);
  LNow := UnixNow;
  LRestored := 0;
  for I := 0 to FBans.Count - 1 do
  begin
    B := TBanRecord(FBans.Objects[I]);
    if not B.Active then
      Continue;
    if B.Expires > LNow then
    begin
      ActionBan(B.Ip, B.Expires - LNow);   { thousands of them go in one batch }
      Inc(LRestored);
    end
    else
    begin
      B.Active := False;
      FDirty := True;
      { a chain-based action was just flushed by actionstart; others keep
        their rules across our restart and need the unban }
      if FAction.StartCmd = '' then
        ActionUnban(B.Ip);
      Log(Format('Unban %s (expired while stopped)', [B.IpText]));
    end;
  end;
  if LRestored > 0 then
    Log(Format('restored %d ban(s) from %s', [LRestored, FCfg.StateFile]));
  FLastPurge := LNow;
  if FDirty then
    SaveState;
end;

procedure TBanEngine.Stop;
begin
  if FWorker <> nil then
  begin
    { a batch in progress stops between clients; what is still queued is dropped }
    DeciderAbort := True;
    FreeAndNil(FWorker);
  end
  else
    FlushAll;
  { the queued firewall calls run before the state is saved and actionstop }
  FreeAndNil(FActions);
  SaveState;
  if FCfg.CleanupOnExit then
    FAction.Stop;
end;

procedure TBanEngine.PrintBans;
var
  I, LActive: Integer;
  B: TBanRecord;
  LNow: Int64;
begin
  LoadState;
  LNow := UnixNow;
  LActive := 0;
  for I := 0 to FBans.Count - 1 do
  begin
    B := TBanRecord(FBans.Objects[I]);
    if not B.Active or (B.Expires <= LNow) then
      Continue;
    Inc(LActive);
    WriteLn(Format('%-39s %7ds left  ban #%d  %s', [B.IpText, B.Expires - LNow, B.Count, B.Reason]));
  end;
  WriteLn(Format('%d active ban(s), %d remembered for bantime.increment, state %s',
    [LActive, FBans.Count - LActive, FCfg.StateFile]));
end;

function TBanEngine.Summary: string;
begin
  Result := Format('%d lines, %d parsed, %d ignored, %d suspicious, %d by hard rules, %d decider ' +
    'requests for %d clients (%d failed), %d review, %d strikes, %d bans, %d unbans', [Stats.Lines,
    Stats.Parsed, Stats.Ignored, Stats.Suspicious, Stats.HardRules, Stats.DeciderCalls, Stats.DeciderClients,
    Stats.DeciderErrors, Stats.Reviews, Stats.Strikes, Stats.Bans, Stats.Unbans]);
end;

end.
