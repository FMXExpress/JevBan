unit Ban.Compat;

(* What jevban needs from Free Pascal's run-time library that Delphi does not
   have under the same name, and the conversions that keep text as bytes.

   jevban treats text as bytes: log lines, JSON bodies, firewall output. In
   Free Pascal a string is AnsiString and already holds bytes. In Delphi a
   string is UTF-16; here each byte is held in one Char (#0..#255), so
   lengths, offsets and comparisons stay what they are in Free Pascal, and
   bytes that are not valid UTF-8 (attack traffic is full of them) survive.
   The functions below do the widening and narrowing where bytes come in or
   go out. File names are the exception: they stay ordinary Delphi strings. *)

{$I jevban.inc}

interface

uses
  SysUtils, Classes {$IFNDEF FPC}, System.Contnrs{$ENDIF};

{$IFNDEF FPC}
type
  QWord = UInt64;
  PtrInt = NativeInt;
  PtrUInt = NativeUInt;
  TFPObjectList = TObjectList;
  TStringArray = TArray<string>;

const
  LineEnding = sLineBreak;
  feInvalidHandle = THandle(-1);
  fsFromBeginning = 0;
  fsFromCurrent = 1;
  fsFromEnd = 2;

function GetTickCount64: UInt64;
function DefaultFormatSettings: TFormatSettings;
function LocalTimeToUniversal(const ALocal: TDateTime): TDateTime;
{ Free Pascal's: a new file name in the temporary folder }
function GetTempFileName: string;
{ Free Pascal's three-argument form }
function BoolToStr(B: Boolean; const ATrue, AFalse: string): string; overload;
{$ENDIF}

var
  { '.' as the decimal point whatever the locale, for JSON and config numbers }
  InvariantFormat: TFormatSettings;

{ ACount bytes at ABuf as a string, one byte per Char }
function BytesToStr(const ABuf; ACount: Integer): string;
{ the bytes of S (each Char's low byte) }
function StrToBytes(const S: string): TBytes;
{ S as an 8-bit string for C APIs (PAnsiChar); in Free Pascal S itself }
function StrToRaw(const S: string): RawByteString;
{ a NUL-terminated 8-bit C string as a string of bytes }
function PAnsiToStr(P: PAnsiChar): string;
{ a file's bytes as a string; raises when it cannot be read }
function ReadFileStr(const APath: string): string;
{ writes S's bytes to APath, replacing it }
procedure WriteFileStr(const APath, S: string);
{ writes S's bytes at the stream's position }
procedure WriteStreamStr(AStream: TStream; const S: string);
{ writes S's bytes to standard output (Delphi's Write would recode them for the console) }
procedure WriteStdOut(const S: string);
{ up to ACount bytes from AHandle's position; '' at the end or on an error }
function FileReadStr(AHandle: THandle; ACount: Integer): string;
{ TStrings.LoadFromFile/SaveToFile, byte for byte }
procedure LoadLines(AList: TStrings; const APath: string);
procedure SaveLines(AList: TStrings; const APath: string);
(* a file name read from a byte-string source (the ini file) as a file name:
   in Delphi the UTF-8 bytes are decoded; in Free Pascal it is unchanged *)
function BytesToPath(const S: string): string;
{ a file name as UTF-8 bytes, for C libraries that take UTF-8 paths }
function PathToUtf8(const APath: string): RawByteString;

implementation

{$IFNDEF FPC}
uses
  {$IFDEF MSWINDOWS}Winapi.Windows,{$ENDIF} System.DateUtils, System.IOUtils;

function GetTickCount64: UInt64;
begin
  Result := Winapi.Windows.GetTickCount64;
end;

function DefaultFormatSettings: TFormatSettings;
begin
  Result := FormatSettings;
end;

function GetTempFileName: string;
begin
  Result := System.IOUtils.TPath.GetTempFileName;
end;

function BoolToStr(B: Boolean; const ATrue, AFalse: string): string;
begin
  if B then
    Result := ATrue
  else
    Result := AFalse;
end;

function LocalTimeToUniversal(const ALocal: TDateTime): TDateTime;
begin
  Result := TTimeZone.Local.ToUniversalTime(ALocal);
end;
{$ENDIF}

function BytesToStr(const ABuf; ACount: Integer): string;
{$IFNDEF FPC}
var
  I: Integer;
  P: PByte;
{$ENDIF}
begin
  if ACount <= 0 then
    Exit('');
  {$IFDEF FPC}
  SetString(Result, PChar(@ABuf), ACount);
  {$ELSE}
  SetLength(Result, ACount);
  P := @ABuf;
  for I := 1 to ACount do
  begin
    Result[I] := Char(P^);
    Inc(P);
  end;
  {$ENDIF}
end;

function StrToBytes(const S: string): TBytes;
{$IFNDEF FPC}
var
  I: Integer;
{$ENDIF}
begin
  Result := nil;
  SetLength(Result, Length(S));
  {$IFDEF FPC}
  if S <> '' then
    Move(S[1], Result[0], Length(S));
  {$ELSE}
  for I := 1 to Length(S) do
    Result[I - 1] := Byte(Ord(S[I]));
  {$ENDIF}
end;

function StrToRaw(const S: string): RawByteString;
{$IFNDEF FPC}
var
  I: Integer;
{$ENDIF}
begin
  {$IFDEF FPC}
  Result := S;
  {$ELSE}
  SetLength(Result, Length(S));
  for I := 1 to Length(S) do
    Result[I] := AnsiChar(Byte(Ord(S[I])));
  {$ENDIF}
end;

function PAnsiToStr(P: PAnsiChar): string;
var
  N: Integer;
begin
  if P = nil then
    Exit('');
  N := 0;
  while P[N] <> #0 do
    Inc(N);
  Result := BytesToStr(P^, N);
end;

function ReadFileStr(const APath: string): string;
var
  F: TFileStream;
  LBytes: TBytes;
  N: Integer;
begin
  F := TFileStream.Create(APath, fmOpenRead or fmShareDenyNone);
  try
    N := Integer(F.Size);
    SetLength(LBytes, N);
    if N > 0 then
      N := F.Read(LBytes[0], N);
    if N > 0 then
      Result := BytesToStr(LBytes[0], N)
    else
      Result := '';
  finally
    F.Free;
  end;
end;

procedure WriteStreamStr(AStream: TStream; const S: string);
{$IFNDEF FPC}
var
  LBytes: TBytes;
{$ENDIF}
begin
  if S = '' then
    Exit;
  {$IFDEF FPC}
  AStream.WriteBuffer(S[1], Length(S));
  {$ELSE}
  LBytes := StrToBytes(S);
  AStream.WriteBuffer(LBytes[0], Length(LBytes));
  {$ENDIF}
end;

procedure WriteStdOut(const S: string);
{$IFNDEF FPC}
var
  F: THandleStream;
{$ENDIF}
begin
  {$IFDEF FPC}
  Write(S);
  {$ELSE}
  Flush(Output);
  F := THandleStream.Create(GetStdHandle(STD_OUTPUT_HANDLE));
  try
    WriteStreamStr(F, S);
  finally
    F.Free;
  end;
  {$ENDIF}
end;

procedure WriteFileStr(const APath, S: string);
var
  F: TFileStream;
begin
  F := TFileStream.Create(APath, fmCreate);
  try
    WriteStreamStr(F, S);
  finally
    F.Free;
  end;
end;

function FileReadStr(AHandle: THandle; ACount: Integer): string;
var
  {$IFNDEF FPC}LBytes: TBytes;{$ENDIF}
  N: Integer;
begin
  Result := '';
  if ACount <= 0 then
    Exit;
  {$IFDEF FPC}
  SetLength(Result, ACount);
  N := FileRead(AHandle, Result[1], ACount);
  if N <= 0 then
    Result := ''
  else if N < ACount then
    SetLength(Result, N);
  {$ELSE}
  SetLength(LBytes, ACount);
  N := FileRead(AHandle, LBytes[0], ACount);
  if N > 0 then
    Result := BytesToStr(LBytes[0], N);
  {$ENDIF}
end;

procedure LoadLines(AList: TStrings; const APath: string);
begin
  {$IFDEF FPC}
  AList.LoadFromFile(APath);
  {$ELSE}
  AList.Text := ReadFileStr(APath);
  {$ENDIF}
end;

procedure SaveLines(AList: TStrings; const APath: string);
begin
  {$IFDEF FPC}
  AList.SaveToFile(APath);
  {$ELSE}
  WriteFileStr(APath, AList.Text);
  {$ENDIF}
end;

function BytesToPath(const S: string): string;
begin
  {$IFDEF FPC}
  Result := S;
  {$ELSE}
  Result := UTF8ToString(StrToRaw(S));
  {$ENDIF}
end;

function PathToUtf8(const APath: string): RawByteString;
begin
  {$IFDEF FPC}
  Result := APath;
  {$ELSE}
  Result := UTF8Encode(APath);
  {$ENDIF}
end;

initialization
  {$IFNDEF FPC}
  (* Free Pascal's defaults, whatever the Windows locale: log lines and
     reports print 0.95 and 10:00:00, as on Linux *)
  FormatSettings.DecimalSeparator := '.';
  FormatSettings.ThousandSeparator := ',';
  FormatSettings.TimeSeparator := ':';
  FormatSettings.DateSeparator := '-';
  {$ENDIF}
  InvariantFormat := {$IFDEF FPC}DefaultFormatSettings{$ELSE}TFormatSettings.Invariant{$ENDIF};
  InvariantFormat.DecimalSeparator := '.';
  InvariantFormat.ThousandSeparator := ',';
end.
