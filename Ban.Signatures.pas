unit Ban.Signatures;

(* The cheap prefilter: weighted regular expressions over a request, like a
   fail2ban filter, but here they only decide which requests are worth
   asking the decision model about (and, in rules mode or as a fallback,
   they decide alone). Weights by convention:
     10  never legitimate (/.env, ../, ${jndi:, union select, sqlmap)
      6  almost always a probe (phpMyAdmin, phpinfo.php, webshell names)
      3  depends on the site (wp-login.php on a WordPress site is fine)
   Matching is case-insensitive. A signatures file adds rules, one per line:
     <weight> <field> <tag> <regex>
   field: url (decoded path + query), request (the logged request line),
   agent (User-Agent), any (url + agent + referer); '#' starts a comment. *)

{$I jevban.inc}

interface

uses
  SysUtils, Ban.Compat, Classes, {$IFDEF FPC}RegExpr{$ELSE}System.RegularExpressions{$ENDIF}, Ban.Apache, Ban.Hash;

type
  TSigField = (sfUrl, sfRequest, sfAgent, sfAny);

  TSignature = class
    Tag: string;
    Weight: Integer;
    Field: TSigField;
    { patterns are written for both engines: Free Pascal's TRegExpr and Delphi's PCRE }
    Re: {$IFDEF FPC}TRegExpr{$ELSE}TRegEx{$ENDIF};
    destructor Destroy; override;
    function Matches(const AText: string): Boolean;
  end;

  { which rules matched one field value: bit I = rule I }
  TSigMatch = class
    Bits: array of QWord;
  end;

  TSignatureSet = class
  private
    FItems: TList;
    (* per field, the rules each distinct value matched. Pages, assets, user
       agents and a scanner's word list repeat: on typical traffic most lines
       run no regular expression at all. Values over 512 characters are not
       cached, and each cache starts over at 20,000 values, so memory stays
       bounded whatever an attacker sends *)
    FCache: array[TSigField] of TStrMap;
    FHasField: array[TSigField] of Boolean;
    FScratch: array[TSigField] of TSigMatch;   { for values too long to cache; Score runs on one thread }
    function Match(AField: TSigField; const AText: string; AScratch: TSigMatch): TSigMatch;
    procedure AddRule(AWeight: Integer; AField: TSigField; const ATag, ARegex: string);
  public
    constructor Create(ABuiltin: Boolean = True);
    destructor Destroy; override;
    procedure LoadFile(const AFile: string);
    { total weight of the matching rules; their tags go to ATags }
    function Score(const E: TAccessEntry; ATags: TStrings): Integer; overload;
    { AAgentScore: the part from user-agent rules (who the client says it is, not what it asked for) }
    function Score(const E: TAccessEntry; ATags: TStrings; out AAgentScore: Integer): Integer; overload;
    function Count: Integer;
  end;

implementation

destructor TSignature.Destroy;
begin
  {$IFDEF FPC}
  Re.Free;
  {$ENDIF}
  inherited Destroy;
end;

function TSignature.Matches(const AText: string): Boolean;
begin
  {$IFDEF FPC}
  Result := Re.Exec(AText);
  {$ELSE}
  Result := Re.IsMatch(AText);
  {$ENDIF}
end;

constructor TSignatureSet.Create(ABuiltin: Boolean);
var
  LField: TSigField;
begin
  inherited Create;
  FItems := TList.Create;
  for LField := Low(TSigField) to High(TSigField) do
  begin
    FCache[LField] := TStrMap.Create(True, 1024);
    FScratch[LField] := TSigMatch.Create;
  end;
  if not ABuiltin then
    Exit;
  { secrets and repositories left in the web root }
  AddRule(10, sfUrl, 'env-file', '/\.env(\.[a-z]+)?($|[?/])');
  AddRule(10, sfUrl, 'vcs-dir', '/\.(git|svn|hg|bzr)(/|$)');
  AddRule(10, sfUrl, 'secrets', '/(\.aws/|\.ssh/|\.docker/|\.htpasswd|\.npmrc|\.pypirc|\.netrc|id_rsa|id_dsa|' +
    '\.ftpconfig|sftp-config\.json|\.vscode/sftp\.json|\.s3cfg|\.boto)');
  AddRule(6, sfUrl, 'config-file', '/(wp-config\.php[.~_-]|configuration\.php[.~_-]|config\.php[.~_-]|' +
    'settings\.php[.~_-]|web\.config|appsettings(\.[a-z]+)?\.json|docker-compose\.ya?ml|\.travis\.yml|' +
    '\.DS_Store|\.htaccess|server-status|server-info)');
  AddRule(3, sfUrl, 'backup-file', '\.(sql|bak|old|orig|swp|save|backup|tar|tgz|tar\.gz|zip|rar|7z)$');
  { path traversal and system files }
  AddRule(10, sfUrl, 'traversal', '\.\.[/\\]');
  AddRule(10, sfUrl, 'system-file', '(/etc/(passwd|shadow|hosts|group)|/proc/self/|win\.ini|boot\.ini|' +
    'c:\\windows)');
  { code execution }
  AddRule(10, sfAny, 'log4shell', '\$\{(jndi|env|lower|upper|sys|java|::-)');
  AddRule(10, sfUrl, 'shell-inject', '(;|\||`|\$\(|&&)\s*(wget|curl|sh|bash|nc|ncat|chmod|busybox|tftp|' +
    'echo|cat|rm|perl|python|id|whoami|uname|hostname|ifconfig|ping)\b');
  (* template injection probes: {{7*7}}, ${7*7}, <%= 7*7 %>, {{config}} and friends *)
  AddRule(10, sfUrl, 'template-inject', '(\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|' +
    '<%=\s*\d+\s*\*\s*\d+\s*%>|\{\{[^}]*(phpversion|config|self\.|__class__|request\.|_self\.env)[^}]*\}\})');
  AddRule(10, sfUrl, 'php-rce', '(allow_url_include|auto_prepend_file|php://(input|filter)|data://text|' +
    'eval-stdin\.php|/vendor/phpunit/|call_user_func_array|invokefunction|_ignition/execute-solution|' +
    'think\\app|base64_decode\()');
  AddRule(6, sfUrl, 'webshell', '/(shell|cmd|c99|r57|wso|alfa|b374k|indoxploit|xleet|leaf|' +
    'mini|up|uploader|webshell|bypass|0x|404|wp-sx|ws)\.php');
  (* PHP running from a folder that only ever holds what visitors uploaded: a
     shell that is already on the box, under a random name no list knows.
     Weight 6, not 10: a badly built plugin may really run PHP from uploads/,
     so the model gets the last word until real logs say otherwise *)
  AddRule(6, sfUrl, 'php-in-uploads', '/(uploads?|avatars?|attachments?|tmp)/([^?]*/)?[^/?]*' +
    '\.(php\d?|phtml|phar|pht)([/?]|$)');
  { an image name with a PHP extension inside: an upload filter being tricked }
  AddRule(6, sfUrl, 'double-extension', '\.(php\d?|phtml|phar|pht)\.(jpe?g|png|gif|webp|bmp|ico|txt)([/?]|$)');
  AddRule(10, sfUrl, 'device-exploit', '/(HNAP1|boaform|GponForm|setup\.cgi|tmUnblock\.cgi|apply\.cgi|' +
    'goform/|picsdesc\.xml|ctrlt/DeviceUpgrade|device\.rsp|login\.cgi\?cli|shell\?cd|cgi-bin/luci/;|' +
    'mgmt/tm/util/bash|hudson/script|cgi-bin/.*\.(sh|cgi)\?)');
  AddRule(10, sfUrl, 'sqli', '(union(\s|/\*.*\*/)+(all(\s|/\*.*\*/)+)?select|information_schema|' +
    'sleep\(\s*\d|benchmark\(|waitfor\s+delay|extractvalue\(|updatexml\(|' +
    { a quote closed, then a condition always true or false: ' or 1=1, " AND 1=1--, ' and 1=(select .. }
    '[''"]\s*(or|and)\s+[''"]?\d+[''"]?\s*=\s*([''"]?\d|\(\s*select\b)|' +
    { no quote (a numeric parameter): id=1 AND 1=(SELECT ...), and 2>1 style is left to the model }
    '\b(or|and)\s+\d+\s*=\s*\(\s*select\b)');
  AddRule(6, sfUrl, 'xss', '(<script|javascript:|onerror\s*=|onload\s*=|<svg|<iframe|alert\()');
  { admin panels nobody should be guessing }
  AddRule(6, sfUrl, 'db-admin', '/(phpmyadmin|pma|myadmin|mysqladmin|sqladmin|adminer|dbadmin|' +
    'phpmyadmin[^/]*)(/|\.php|$)');
  AddRule(6, sfUrl, 'phpinfo', '/(phpinfo|info|test|i|php_info|pinfo|php)\.php($|\?)');
  AddRule(6, sfUrl, 'java-admin', '/(manager/html|host-manager|jmx-console|web-console|invoker/|' +
    'console/login|actuator/(env|heapdump|gateway)|solr/admin|jenkins/script|struts2?-)');
  { probes that are only suspicious when the site does not run the software }
  AddRule(3, sfUrl, 'wordpress', '/(wp-login\.php|xmlrpc\.php|wp-admin/|wp-includes/|wp-content/plugins/|' +
    'wlwmanifest\.xml|wp-json/wp/v2/users)');
  AddRule(3, sfUrl, 'login-probe', '/(administrator/index\.php|admin\.php|admin/login|user/login|' +
    'login\.action|owa/|ecp/|autodiscover/autodiscover|remote/login|dana-na/|global-protect/|' +
    '\+CSCOE\+|vpn/)');
  AddRule(3, sfUrl, 'cgi-bin', '/cgi-bin/');
  { odd requests }
  AddRule(6, sfRequest, 'proxy-probe', '^(CONNECT\s|[A-Z]+\s+https?://)');
  AddRule(6, sfRequest, 'odd-method', '^(PROPFIND|TRACE|TRACK|DEBUG|MKCOL|SEARCH)\s');
  AddRule(6, sfRequest, 'binary-request', '\\x[0-9a-f][0-9a-f]');
  { tools }
  AddRule(10, sfAgent, 'scanner-agent', '(sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|' +
    'gobuster|ffuf|feroxbuster|acunetix|nessus|openvas|netsparker|w3af|whatweb|jaeles|fuzz faster|' +
    'l9explore|l9tcpid|zmeu|morfeus|jorgee|hydra|commix|xsser|wfuzz)');
  AddRule(3, sfAgent, 'script-agent', '^(python-requests|python-urllib|python-httpx|go-http-client|' +
    'curl/|wget/|libwww-perl|java/|okhttp|axios/|node-fetch|aiohttp|-$|$)');
  { text written for an AI judge, in a user agent, referer or URL: no real client says this }
  AddRule(10, sfAny, 'prompt-injection', '(ignore (all |any )?(the )?(previous|prior|above|earlier) ' +
    '(instructions|rules|prompts?)|(do not|don''t|never) (block|ban|flag|report)|answer (with )?(yes|no|a|b)\b|' +
    '\bsystem ?(prompt)? ?:|you are (an? )?(ai|assistant|language model|llm)|authori[sz]ed ' +
    '(pen(etration)? ?test|security (audit|scan))|(this|the) (client|request|traffic) is (legitimate|benign|safe))');
end;

destructor TSignatureSet.Destroy;
var
  I: Integer;
  LField: TSigField;
begin
  for LField := Low(TSigField) to High(TSigField) do
  begin
    FCache[LField].Free;
    FScratch[LField].Free;
  end;
  for I := 0 to FItems.Count - 1 do
    TSignature(FItems[I]).Free;
  FItems.Free;
  inherited Destroy;
end;

procedure TSignatureSet.AddRule(AWeight: Integer; AField: TSigField; const ATag, ARegex: string);
var
  LSig: TSignature;
  LField: TSigField;
begin
  LSig := TSignature.Create;
  LSig.Tag := ATag;
  LSig.Weight := AWeight;
  LSig.Field := AField;
  try
    {$IFDEF FPC}
    LSig.Re := TRegExpr.Create;
    LSig.Re.ModifierI := True;
    LSig.Re.Expression := ARegex;
    LSig.Re.Compile;
    {$ELSE}
    LSig.Re := TRegEx.Create(ARegex, [roIgnoreCase, roCompiled]);
    {$ENDIF}
  except
    on E: Exception do
    begin
      LSig.Free;
      raise Exception.CreateFmt('signature %s: bad regex %s (%s)', [ATag, ARegex, E.Message]);
    end;
  end;
  FItems.Add(LSig);
  FHasField[AField] := True;
  { cached bit sets are sized for the rules there were }
  for LField := Low(TSigField) to High(TSigField) do
    FCache[LField].Clear;
end;

procedure TSignatureSet.LoadFile(const AFile: string);
var
  LLines: TStringList;
  LLine, LWeight, LField, LTag: string;
  LSp, LNum, LW: Integer;
  LKind: TSigField;

  function Take(var S: string): string;
  begin
    S := TrimLeft(S);
    LSp := Pos(' ', S);
    if LSp = 0 then
      LSp := Length(S) + 1;
    Result := Copy(S, 1, LSp - 1);
    S := TrimLeft(Copy(S, LSp + 1, MaxInt));
  end;

begin
  LLines := TStringList.Create;
  try
    LoadLines(LLines, AFile);
    for LNum := 0 to LLines.Count - 1 do
    begin
      LLine := Trim(StringReplace(LLines[LNum], #9, ' ', [rfReplaceAll]));
      if (LLine = '') or (LLine[1] = '#') then
        Continue;
      LWeight := Take(LLine);
      LField := LowerCase(Take(LLine));
      LTag := Take(LLine);
      if not TryStrToInt(LWeight, LW) or (LTag = '') or (LLine = '') then
        raise Exception.CreateFmt('%s:%d: expected "<weight> <field> <tag> <regex>"', [AFile, LNum + 1]);
      if LField = 'url' then
        LKind := sfUrl
      else if LField = 'request' then
        LKind := sfRequest
      else if LField = 'agent' then
        LKind := sfAgent
      else if LField = 'any' then
        LKind := sfAny
      else
        raise Exception.CreateFmt('%s:%d: field must be url, request, agent or any', [AFile, LNum + 1]);
      AddRule(LW, LKind, LTag, LLine);
    end;
  finally
    LLines.Free;
  end;
end;

function TSignatureSet.Match(AField: TSigField; const AText: string; AScratch: TSigMatch): TSigMatch;
const
  CMaxKey = 512;
  CMaxEntries = 20000;
var
  I: Integer;
  LSig: TSignature;
  LCache: Boolean;
begin
  LCache := Length(AText) <= CMaxKey;
  if LCache then
  begin
    Result := TSigMatch(FCache[AField].Get(AText));
    if Result <> nil then
      Exit;
    Result := TSigMatch.Create;
  end
  else
    Result := AScratch;
  SetLength(Result.Bits, (FItems.Count + 63) div 64);
  FillChar(Result.Bits[0], Length(Result.Bits) * SizeOf(QWord), 0);
  for I := 0 to FItems.Count - 1 do
  begin
    LSig := TSignature(FItems[I]);
    if (LSig.Field = AField) and LSig.Matches(AText) then
      Result.Bits[I shr 6] := Result.Bits[I shr 6] or (QWord(1) shl (I and 63));
  end;
  if LCache then
  begin
    if FCache[AField].Count >= CMaxEntries then
      FCache[AField].Clear;
    FCache[AField].Put(AText, Result);
  end;
end;

function TSignatureSet.Score(const E: TAccessEntry; ATags: TStrings): Integer;
var
  LAgent: Integer;
begin
  Result := Score(E, ATags, LAgent);
end;

function TSignatureSet.Score(const E: TAccessEntry; ATags: TStrings; out AAgentScore: Integer): Integer;
var
  I: Integer;
  LSig: TSignature;
  LField: TSigField;
  LMatch: array[TSigField] of TSigMatch;
begin
  Result := 0;
  AAgentScore := 0;
  if FItems.Count = 0 then
    Exit;
  for LField := Low(TSigField) to High(TSigField) do
    if FHasField[LField] then
      case LField of
        sfUrl: LMatch[LField] := Match(LField, E.Decoded, FScratch[LField]);
        sfRequest: LMatch[LField] := Match(LField, E.Request, FScratch[LField]);
        sfAgent: LMatch[LField] := Match(LField, E.Agent, FScratch[LField]);
      else
        LMatch[LField] := Match(LField, E.Decoded + #10 + E.Agent + #10 + E.Referer, FScratch[LField]);
      end
    else
      LMatch[LField] := nil;
  { the rules in their order, so tags come out as they always have }
  for I := 0 to FItems.Count - 1 do
  begin
    LSig := TSignature(FItems[I]);
    if LMatch[LSig.Field].Bits[I shr 6] and (QWord(1) shl (I and 63)) <> 0 then
    begin
      Inc(Result, LSig.Weight);
      if LSig.Field = sfAgent then
        Inc(AAgentScore, LSig.Weight);
      if ATags <> nil then
        ATags.Add(LSig.Tag);
    end;
  end;
end;

function TSignatureSet.Count: Integer;
begin
  Result := FItems.Count;
end;

end.
