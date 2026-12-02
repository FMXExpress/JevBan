unit Ban.Json;

(* A small JSON document model with the part of fpjson's interface jevban
   uses (TJSONData, TJSONObject, TJSONArray, GetJSON, Get/Find/Add, AsJSON,
   FormatJSON), so the same code compiles with Free Pascal and with Delphi,
   whose JSON library is a different interface.

   Strings hold bytes, as everywhere in jevban (in Delphi one byte per Char,
   see Ban.Compat): a \u escape in the input becomes its UTF-8 bytes, and
   text is written back as it is held, escaping what JSON requires (quote,
   backslash, control characters) and any byte that is not valid UTF-8
   (see JSONEscape).

   Numbers keep the text they were read with, so an integer prints as it
   came and a float is read with the invariant decimal point. A key given
   twice in one object is refused, as fpjson refuses it.

   The parser is strict RFC 8259 where fpjson is lax: it refuses text after
   the value, leading zeros, lone surrogates, raw control characters in a
   string, unquoted names and single quotes. Log lines and API responses are
   attacker-reachable input; anything that is not JSON is not read as JSON. *)

{$I jevban.inc}

interface

uses
  SysUtils, Classes, Math, Ban.Compat;

type
  TJSONtype = (jtUnknown, jtNumber, jtString, jtBoolean, jtNull, jtArray, jtObject);

  TFormatOption = (foSingleLineArray, foSingleLineObject, foSkipWhiteSpace);
  TFormatOptions = set of TFormatOption;

  EJSON = class(Exception);

  TJSONArray = class;
  TJSONObject = class;

  TJSONData = class
  protected
    function GetCount: Integer; virtual;
    function GetItem(AIndex: Integer): TJSONData; virtual;
    function GetAsString: string; virtual;
    function GetAsFloat: Double; virtual;
    function GetAsInt64: Int64; virtual;
    function GetAsInteger: Integer;
    function GetAsBoolean: Boolean; virtual;
    procedure WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean); virtual; abstract;
  public
    function JSONType: TJSONtype; virtual; abstract;
    function Clone: TJSONData; virtual; abstract;
    function AsJSON: string;
    { indented two spaces; the options keep arrays or objects on one line }
    function FormatJSON(AOptions: TFormatOptions = []): string;
    { a dotted path of object member names: 'error.code' }
    function FindPath(const APath: string): TJSONData;
    function IsNull: Boolean;
    property Count: Integer read GetCount;
    property Items[AIndex: Integer]: TJSONData read GetItem; default;
    property AsString: string read GetAsString;
    property AsFloat: Double read GetAsFloat;
    property AsInt64: Int64 read GetAsInt64;
    property AsInteger: Integer read GetAsInteger;
    property AsBoolean: Boolean read GetAsBoolean;
  end;

  TJSONString = class(TJSONData)
  private
    FValue: string;
  protected
    function GetAsString: string; override;
    function GetAsFloat: Double; override;
    function GetAsInt64: Int64; override;
    function GetAsBoolean: Boolean; override;
    procedure WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean); override;
  public
    constructor Create(const AValue: string);
    function JSONType: TJSONtype; override;
    function Clone: TJSONData; override;
  end;

  TJSONNumber = class(TJSONData)
  private
    FText: string;      { as read or as produced: '42', '-0.5', '1.5e3' }
    FIsFloat: Boolean;
  protected
    function GetAsString: string; override;
    function GetAsFloat: Double; override;
    function GetAsInt64: Int64; override;
    function GetAsBoolean: Boolean; override;
    procedure WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean); override;
  public
    constructor CreateText(const AText: string);
    constructor CreateInt(AValue: Int64);
    constructor CreateFloat(AValue: Double);
    function JSONType: TJSONtype; override;
    function Clone: TJSONData; override;
    function IsFloat: Boolean;
  end;

  TJSONBoolean = class(TJSONData)
  private
    FValue: Boolean;
  protected
    function GetAsString: string; override;
    function GetAsInt64: Int64; override;
    function GetAsFloat: Double; override;
    function GetAsBoolean: Boolean; override;
    procedure WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean); override;
  public
    constructor Create(AValue: Boolean);
    function JSONType: TJSONtype; override;
    function Clone: TJSONData; override;
  end;

  TJSONNull = class(TJSONData)
  protected
    procedure WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean); override;
  public
    function JSONType: TJSONtype; override;
    function Clone: TJSONData; override;
  end;

  TJSONArray = class(TJSONData)
  private
    FItems: TList;
  protected
    function GetCount: Integer; override;
    function GetItem(AIndex: Integer): TJSONData; override;
    procedure WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean); override;
  public
    constructor Create; overload;
    { values as fpjson takes them: strings, integers, floats, booleans, objects (TJSONData) }
    constructor Create(const AValues: array of const); overload;
    destructor Destroy; override;
    function JSONType: TJSONtype; override;
    function Clone: TJSONData; override;
    function Add(AValue: TJSONData): Integer; overload;
    function Add(const AValue: string): Integer; overload;
    function Add(AValue: Integer): Integer; overload;
    function Add(AValue: Int64): Integer; overload;
    function Add(AValue: Boolean): Integer; overload;
    function Add(AValue: Double): Integer; overload;
    procedure Delete(AIndex: Integer);
    { removes AItem from the array and frees it }
    procedure Remove(AItem: TJSONData);
    procedure Clear;
  end;

  TJSONObject = class(TJSONData)
  private
    FNames: TStringList;   { names in order; Objects[] are the values (owned) }
    function GetName(AIndex: Integer): string;
    function GetStrings(const AName: string): string;
    function GetObjects(const AName: string): TJSONObject;
    function GetArrays(const AName: string): TJSONArray;
    function GetIntegers(const AName: string): Integer;
    function GetFloats(const AName: string): Double;
    function GetBooleans(const AName: string): Boolean;
    function Need(const AName: string): TJSONData;
  protected
    function GetCount: Integer; override;
    function GetItem(AIndex: Integer): TJSONData; override;
    procedure WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean); override;
  public
    constructor Create; overload;
    { name, value, name, value, ... }
    constructor Create(const ANameValues: array of const); overload;
    destructor Destroy; override;
    function JSONType: TJSONtype; override;
    function Clone: TJSONData; override;
    function IndexOfName(const AName: string): Integer;
    { adds, or replaces the value of a name already there }
    function Add(const AName: string; AValue: TJSONData): Integer; overload;
    function Add(const AName, AValue: string): Integer; overload;
    function Add(const AName: string; AValue: Integer): Integer; overload;
    function Add(const AName: string; AValue: Int64): Integer; overload;
    function Add(const AName: string; AValue: Boolean): Integer; overload;
    function Add(const AName: string; AValue: Double): Integer; overload;
    function Find(const AName: string): TJSONData; overload;
    function Find(const AName: string; out AValue: TJSONData): Boolean; overload;
    function Find(const AName: string; out AValue: TJSONObject): Boolean; overload;
    function Find(const AName: string; out AValue: TJSONArray): Boolean; overload;
    (* the value of AName when it is there with the matching JSON type (a
       string for a string, a number for a number, true/false for a Boolean),
       else ADefault; as fpjson's Get *)
    function Get(const AName: string; const ADefault: string): string; overload;
    function Get(const AName: string; ADefault: Integer): Integer; overload;
    function Get(const AName: string; ADefault: Int64): Int64; overload;
    function Get(const AName: string; ADefault: Double): Double; overload;
    function Get(const AName: string; ADefault: Boolean): Boolean; overload;
    { removes AName and returns its value, now the caller's; nil if missing }
    function Extract(const AName: string): TJSONData;
    procedure Delete(const AName: string); overload;
    procedure Delete(AIndex: Integer); overload;
    procedure Clear;
    property Names[AIndex: Integer]: string read GetName;
    property Strings[const AName: string]: string read GetStrings;
    property Objects[const AName: string]: TJSONObject read GetObjects;
    property Arrays[const AName: string]: TJSONArray read GetArrays;
    property Integers[const AName: string]: Integer read GetIntegers;
    property Floats[const AName: string]: Double read GetFloats;
    property Booleans[const AName: string]: Boolean read GetBooleans;
  end;

{ parses AText (an object, array or scalar); raises EJSON on anything that is not JSON }
function GetJSON(const AText: string): TJSONData;
{ AText escaped for a JSON string, without the quotes }
function JSONEscape(const AText: string): string;

implementation

{ TJSONData }

function TJSONData.GetCount: Integer;
begin
  Result := 0;
end;

function TJSONData.GetItem(AIndex: Integer): TJSONData;
begin
  raise EJSON.Create('not an array or object');
end;

function TJSONData.GetAsString: string;
begin
  raise EJSON.Create('not a scalar');
end;

function TJSONData.GetAsFloat: Double;
begin
  raise EJSON.Create('not a number');
end;

function TJSONData.GetAsInt64: Int64;
begin
  raise EJSON.Create('not a number');
end;

function TJSONData.GetAsInteger: Integer;
begin
  Result := Integer(GetAsInt64);
end;

function TJSONData.GetAsBoolean: Boolean;
begin
  raise EJSON.Create('not a boolean');
end;

function TJSONData.AsJSON: string;
begin
  Result := '';
  WriteTo(Result, 0, [foSingleLineArray, foSingleLineObject, foSkipWhiteSpace], False);
end;

function TJSONData.FormatJSON(AOptions: TFormatOptions): string;
begin
  Result := '';
  WriteTo(Result, 0, AOptions, not (foSkipWhiteSpace in AOptions) or
    not ((foSingleLineArray in AOptions) and (foSingleLineObject in AOptions)));
end;

function TJSONData.FindPath(const APath: string): TJSONData;
var
  LRest, LName: string;
  P: Integer;
begin
  Result := Self;
  LRest := APath;
  while (LRest <> '') and (Result <> nil) do
  begin
    P := Pos('.', LRest);
    if P = 0 then
      P := Length(LRest) + 1;
    LName := Copy(LRest, 1, P - 1);
    LRest := Copy(LRest, P + 1, MaxInt);
    if Result.JSONType <> jtObject then
      Exit(nil);
    Result := TJSONObject(Result).Find(LName);
  end;
end;

function TJSONData.IsNull: Boolean;
begin
  Result := JSONType = jtNull;
end;

{ writing }

{ the length of the valid UTF-8 sequence at AText[I], 0 if there is none }
function Utf8SeqLen(const AText: string; I: Integer): Integer;
var
  C, C2: Integer;
  K: Integer;
begin
  Result := 0;
  C := Ord(AText[I]);
  case C of
    $C2..$DF: Result := 2;
    $E0..$EF: Result := 3;
    $F0..$F4: Result := 4;
  else
    Exit;
  end;
  if I + Result - 1 > Length(AText) then
    Exit(0);
  for K := 1 to Result - 1 do
    if (Ord(AText[I + K]) < $80) or (Ord(AText[I + K]) > $BF) then
      Exit(0);
  { no overlong forms, no surrogates, nothing past U+10FFFF }
  C2 := Ord(AText[I + 1]);
  if ((C = $E0) and (C2 < $A0)) or ((C = $ED) and (C2 > $9F)) or ((C = $F0) and (C2 < $90)) or
     ((C = $F4) and (C2 > $8F)) then
    Result := 0;
end;

(* AText for a JSON string, without the quotes. The result is always valid
   UTF-8, whatever log lines put in: valid UTF-8 is kept as it is, a byte that
   is not part of any is written \u00XX (read as Latin-1), so an API never
   refuses the body. Quote, backslash and control characters are escaped; a
   Char above #255 (a Delphi string from outside, such as a file name) is
   written \uXXXX *)
function JSONEscape(const AText: string): string;
const
  CHex: array[0..15] of Char = ('0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f');
var
  I, K, N, L: Integer;
  C: Char;

  procedure Put(AC: Char);
  begin
    Inc(N);
    if N > Length(Result) then
      SetLength(Result, N * 2 + 16);
    Result[N] := AC;
  end;

  procedure PutU(AValue: Integer);
  begin
    Put('\');
    Put('u');
    Put(CHex[(AValue shr 12) and 15]);
    Put(CHex[(AValue shr 8) and 15]);
    Put(CHex[(AValue shr 4) and 15]);
    Put(CHex[AValue and 15]);
  end;

begin
  { most strings need nothing }
  I := 1;
  while (I <= Length(AText)) and (AText[I] >= ' ') and (Ord(AText[I]) < $80) and (AText[I] <> '"') and
    (AText[I] <> '\') do
    Inc(I);
  if I > Length(AText) then
    Exit(AText);
  Result := Copy(AText, 1, I - 1);
  N := I - 1;
  SetLength(Result, Length(AText) + 16);
  while I <= Length(AText) do
  begin
    C := AText[I];
    if (C = '"') or (C = '\') then
    begin
      Put('\');
      Put(C);
    end
    else if C < ' ' then
      case C of
        #8: begin Put('\'); Put('b'); end;
        #9: begin Put('\'); Put('t'); end;
        #10: begin Put('\'); Put('n'); end;
        #12: begin Put('\'); Put('f'); end;
        #13: begin Put('\'); Put('r'); end;
      else
        PutU(Ord(C));
      end
    else if Ord(C) < $80 then
      Put(C)
    else if Ord(C) > $FF then
      PutU(Ord(C))
    else
    begin
      L := Utf8SeqLen(AText, I);
      if L = 0 then
        PutU(Ord(C))
      else
      begin
        for K := 0 to L - 1 do
          Put(AText[I + K]);
        Inc(I, L - 1);
      end;
    end;
    Inc(I);
  end;
  SetLength(Result, N);
end;

procedure Newline(var S: string; AIndent: Integer);
begin
  S := S + #10 + StringOfChar(' ', AIndent * 2);
end;

{ TJSONString }

constructor TJSONString.Create(const AValue: string);
begin
  inherited Create;
  FValue := AValue;
end;

function TJSONString.JSONType: TJSONtype;
begin
  Result := jtString;
end;

function TJSONString.Clone: TJSONData;
begin
  Result := TJSONString.Create(FValue);
end;

function TJSONString.GetAsString: string;
begin
  Result := FValue;
end;

function TJSONString.GetAsFloat: Double;
begin
  if not TryStrToFloat(FValue, Result, InvariantFormat) then
    raise EJSON.CreateFmt('"%s" is not a number', [FValue]);
end;

function TJSONString.GetAsInt64: Int64;
begin
  Result := StrToInt64(FValue);
end;

function TJSONString.GetAsBoolean: Boolean;
begin
  Result := StrToBool(FValue);
end;

procedure TJSONString.WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean);
begin
  S := S + '"' + JSONEscape(FValue) + '"';
end;

{ TJSONNumber }

constructor TJSONNumber.CreateText(const AText: string);
begin
  inherited Create;
  FText := AText;
  FIsFloat := (Pos('.', AText) > 0) or (Pos('e', AText) > 0) or (Pos('E', AText) > 0);
end;

constructor TJSONNumber.CreateInt(AValue: Int64);
begin
  inherited Create;
  FText := IntToStr(AValue);
end;

constructor TJSONNumber.CreateFloat(AValue: Double);
var
  LBack: Double;
begin
  inherited Create;
  { the shortest of 15 or 17 digits that reads back as the same Double; '.' whatever the locale }
  FText := FloatToStrF(AValue, ffGeneral, 15, 0, InvariantFormat);
  LBack := StrToFloatDef(FText, NaN, InvariantFormat);   { a Double: Extended may be wider }
  if LBack <> AValue then
    FText := FloatToStrF(AValue, ffGeneral, 17, 0, InvariantFormat);
  if (Pos('.', FText) = 0) and (Pos('E', FText) = 0) and (Pos('N', FText) = 0) and (Pos('I', FText) = 0) then
    FText := FText + '.0';
  FIsFloat := True;
end;

function TJSONNumber.JSONType: TJSONtype;
begin
  Result := jtNumber;
end;

function TJSONNumber.Clone: TJSONData;
begin
  Result := TJSONNumber.CreateText(FText);
end;

function TJSONNumber.IsFloat: Boolean;
begin
  Result := FIsFloat;
end;

function TJSONNumber.GetAsString: string;
begin
  Result := FText;
end;

function TJSONNumber.GetAsFloat: Double;
begin
  if not TryStrToFloat(FText, Result, InvariantFormat) then
    raise EJSON.CreateFmt('bad number %s', [FText]);
end;

function TJSONNumber.GetAsInt64: Int64;
begin
  if FIsFloat then
    Result := Round(GetAsFloat)
  else
    Result := StrToInt64(FText);
end;

function TJSONNumber.GetAsBoolean: Boolean;
begin
  Result := GetAsFloat <> 0;
end;

procedure TJSONNumber.WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean);
begin
  S := S + FText;
end;

{ TJSONBoolean }

constructor TJSONBoolean.Create(AValue: Boolean);
begin
  inherited Create;
  FValue := AValue;
end;

function TJSONBoolean.JSONType: TJSONtype;
begin
  Result := jtBoolean;
end;

function TJSONBoolean.Clone: TJSONData;
begin
  Result := TJSONBoolean.Create(FValue);
end;

function TJSONBoolean.GetAsString: string;
begin
  if FValue then Result := 'True' else Result := 'False';   { as fpjson prints it }
end;

function TJSONBoolean.GetAsInt64: Int64;
begin
  Result := Ord(FValue);
end;

function TJSONBoolean.GetAsFloat: Double;
begin
  Result := Ord(FValue);
end;

function TJSONBoolean.GetAsBoolean: Boolean;
begin
  Result := FValue;
end;

procedure TJSONBoolean.WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean);
begin
  if FValue then S := S + 'true' else S := S + 'false';
end;

{ TJSONNull }

function TJSONNull.JSONType: TJSONtype;
begin
  Result := jtNull;
end;

function TJSONNull.Clone: TJSONData;
begin
  Result := TJSONNull.Create;
end;

procedure TJSONNull.WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean);
begin
  S := S + 'null';
end;

{ values given as array of const }

function FromVarRec(const V: TVarRec): TJSONData;
begin
  case V.VType of
    vtInteger: Result := TJSONNumber.CreateInt(V.VInteger);
    vtInt64: Result := TJSONNumber.CreateInt(V.VInt64^);
    vtBoolean: Result := TJSONBoolean.Create(V.VBoolean);
    vtExtended: Result := TJSONNumber.CreateFloat(V.VExtended^);
    vtCurrency: Result := TJSONNumber.CreateFloat(V.VCurrency^);
    vtChar: Result := TJSONString.Create(string(V.VChar));
    vtWideChar: Result := TJSONString.Create(string(V.VWideChar));
    vtString: Result := TJSONString.Create(string(V.VString^));
    vtAnsiString: Result := TJSONString.Create(string(AnsiString(V.VAnsiString)));
    vtWideString: Result := TJSONString.Create(string(WideString(V.VWideString)));
    {$IFDEF UNICODE}
    vtUnicodeString: Result := TJSONString.Create(string(UnicodeString(V.VUnicodeString)));
    {$ENDIF}
    vtPChar: Result := TJSONString.Create(string(V.VPChar));
    vtPWideChar: Result := TJSONString.Create(string(V.VPWideChar));
    {$IFDEF FPC}
    vtQWord: Result := TJSONNumber.CreateInt(Int64(V.VQWord^));
    {$ENDIF}
    vtObject:
      if V.VObject = nil then
        Result := TJSONNull.Create
      else if V.VObject is TJSONData then
        Result := TJSONData(V.VObject)   { taken over, as fpjson does }
      else
        raise EJSON.CreateFmt('cannot add a %s', [V.VObject.ClassName]);
    vtPointer:
      if V.VPointer = nil then
        Result := TJSONNull.Create
      else
        raise EJSON.Create('cannot add a pointer');
  else
    raise EJSON.CreateFmt('cannot add a value of type %d', [V.VType]);
  end;
end;

{ TJSONArray }

constructor TJSONArray.Create;
begin
  inherited Create;
  FItems := TList.Create;
end;

constructor TJSONArray.Create(const AValues: array of const);
var
  I: Integer;
begin
  Create;
  for I := Low(AValues) to High(AValues) do
    Add(FromVarRec(AValues[I]));
end;

destructor TJSONArray.Destroy;
begin
  Clear;
  FItems.Free;
  inherited Destroy;
end;

function TJSONArray.JSONType: TJSONtype;
begin
  Result := jtArray;
end;

function TJSONArray.Clone: TJSONData;
var
  I: Integer;
  R: TJSONArray;
begin
  R := TJSONArray.Create;
  for I := 0 to FItems.Count - 1 do
    R.Add(TJSONData(FItems[I]).Clone);
  Result := R;
end;

function TJSONArray.GetCount: Integer;
begin
  Result := FItems.Count;
end;

function TJSONArray.GetItem(AIndex: Integer): TJSONData;
begin
  Result := TJSONData(FItems[AIndex]);
end;

function TJSONArray.Add(AValue: TJSONData): Integer;
begin
  Result := FItems.Add(AValue);
end;

function TJSONArray.Add(const AValue: string): Integer;
begin
  Result := Add(TJSONString.Create(AValue));
end;

function TJSONArray.Add(AValue: Integer): Integer;
begin
  Result := Add(TJSONNumber.CreateInt(AValue));
end;

function TJSONArray.Add(AValue: Int64): Integer;
begin
  Result := Add(TJSONNumber.CreateInt(AValue));
end;

function TJSONArray.Add(AValue: Boolean): Integer;
begin
  Result := Add(TJSONBoolean.Create(AValue));
end;

function TJSONArray.Add(AValue: Double): Integer;
begin
  Result := Add(TJSONNumber.CreateFloat(AValue));
end;

procedure TJSONArray.Delete(AIndex: Integer);
begin
  TJSONData(FItems[AIndex]).Free;
  FItems.Delete(AIndex);
end;

procedure TJSONArray.Remove(AItem: TJSONData);
var
  I: Integer;
begin
  I := FItems.IndexOf(AItem);
  if I >= 0 then
    Delete(I);
end;

procedure TJSONArray.Clear;
var
  I: Integer;
begin
  for I := 0 to FItems.Count - 1 do
    TJSONData(FItems[I]).Free;
  FItems.Clear;
end;

procedure TJSONArray.WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean);
var
  I: Integer;
  LLines: Boolean;
begin
  if FItems.Count = 0 then
  begin
    S := S + '[]';
    Exit;
  end;
  LLines := APretty and not (foSingleLineArray in AOptions);
  S := S + '[';
  for I := 0 to FItems.Count - 1 do
  begin
    if I > 0 then
    begin
      S := S + ',';
      if APretty and not LLines and not (foSkipWhiteSpace in AOptions) then
        S := S + ' ';
    end;
    if LLines then
      Newline(S, AIndent + 1);
    TJSONData(FItems[I]).WriteTo(S, AIndent + 1, AOptions, APretty);
  end;
  if LLines then
    Newline(S, AIndent);
  S := S + ']';
end;

{ TJSONObject }

constructor TJSONObject.Create;
begin
  inherited Create;
  FNames := TStringList.Create;
  FNames.CaseSensitive := True;
end;

constructor TJSONObject.Create(const ANameValues: array of const);
var
  I: Integer;
  LName: string;
begin
  Create;
  if Odd(Length(ANameValues)) then
    raise EJSON.Create('names and values must come in pairs');
  I := Low(ANameValues);
  while I < High(ANameValues) do
  begin
    case ANameValues[I].VType of
      vtString: LName := string(ANameValues[I].VString^);
      vtAnsiString: LName := string(AnsiString(ANameValues[I].VAnsiString));
      {$IFDEF UNICODE}
      vtUnicodeString: LName := string(UnicodeString(ANameValues[I].VUnicodeString));
      {$ENDIF}
      vtChar: LName := string(ANameValues[I].VChar);
      vtWideChar: LName := string(ANameValues[I].VWideChar);
      vtPChar: LName := string(ANameValues[I].VPChar);
    else
      raise EJSON.Create('a member name must be text');
    end;
    Add(LName, FromVarRec(ANameValues[I + 1]));
    Inc(I, 2);
  end;
end;

destructor TJSONObject.Destroy;
begin
  Clear;
  FNames.Free;
  inherited Destroy;
end;

function TJSONObject.JSONType: TJSONtype;
begin
  Result := jtObject;
end;

function TJSONObject.Clone: TJSONData;
var
  I: Integer;
  R: TJSONObject;
begin
  R := TJSONObject.Create;
  for I := 0 to FNames.Count - 1 do
    R.Add(FNames[I], TJSONData(FNames.Objects[I]).Clone);
  Result := R;
end;

function TJSONObject.GetCount: Integer;
begin
  Result := FNames.Count;
end;

function TJSONObject.GetItem(AIndex: Integer): TJSONData;
begin
  Result := TJSONData(FNames.Objects[AIndex]);
end;

function TJSONObject.GetName(AIndex: Integer): string;
begin
  Result := FNames[AIndex];
end;

function TJSONObject.IndexOfName(const AName: string): Integer;
var
  I: Integer;
begin
  { objects are small: a scan in order keeps the first of equal names first }
  for I := 0 to FNames.Count - 1 do
    if FNames[I] = AName then
      Exit(I);
  Result := -1;
end;

function TJSONObject.Add(const AName: string; AValue: TJSONData): Integer;
begin
  Result := IndexOfName(AName);
  if Result >= 0 then
  begin
    TJSONData(FNames.Objects[Result]).Free;
    FNames.Objects[Result] := AValue;
  end
  else
    Result := FNames.AddObject(AName, AValue);
end;

function TJSONObject.Add(const AName, AValue: string): Integer;
begin
  Result := Add(AName, TJSONString.Create(AValue));
end;

function TJSONObject.Add(const AName: string; AValue: Integer): Integer;
begin
  Result := Add(AName, TJSONNumber.CreateInt(AValue));
end;

function TJSONObject.Add(const AName: string; AValue: Int64): Integer;
begin
  Result := Add(AName, TJSONNumber.CreateInt(AValue));
end;

function TJSONObject.Add(const AName: string; AValue: Boolean): Integer;
begin
  Result := Add(AName, TJSONBoolean.Create(AValue));
end;

function TJSONObject.Add(const AName: string; AValue: Double): Integer;
begin
  Result := Add(AName, TJSONNumber.CreateFloat(AValue));
end;

function TJSONObject.Find(const AName: string): TJSONData;
var
  I: Integer;
begin
  I := IndexOfName(AName);
  if I < 0 then
    Result := nil
  else
    Result := TJSONData(FNames.Objects[I]);
end;

function TJSONObject.Find(const AName: string; out AValue: TJSONData): Boolean;
begin
  AValue := Find(AName);
  Result := AValue <> nil;
end;

function TJSONObject.Find(const AName: string; out AValue: TJSONObject): Boolean;
var
  D: TJSONData;
begin
  D := Find(AName);
  Result := (D <> nil) and (D.JSONType = jtObject);
  if Result then
    AValue := TJSONObject(D)
  else
    AValue := nil;
end;

function TJSONObject.Find(const AName: string; out AValue: TJSONArray): Boolean;
var
  D: TJSONData;
begin
  D := Find(AName);
  Result := (D <> nil) and (D.JSONType = jtArray);
  if Result then
    AValue := TJSONArray(D)
  else
    AValue := nil;
end;

function TJSONObject.Get(const AName: string; const ADefault: string): string;
var
  D: TJSONData;
begin
  D := Find(AName);
  if (D = nil) or (D.JSONType <> jtString) then
    Result := ADefault
  else
    Result := D.AsString;
end;

function TJSONObject.Get(const AName: string; ADefault: Integer): Integer;
var
  D: TJSONData;
begin
  D := Find(AName);
  if (D = nil) or (D.JSONType <> jtNumber) then
    Result := ADefault
  else
    Result := D.AsInteger;
end;

function TJSONObject.Get(const AName: string; ADefault: Int64): Int64;
var
  D: TJSONData;
begin
  D := Find(AName);
  if (D = nil) or (D.JSONType <> jtNumber) then
    Result := ADefault
  else
    Result := D.AsInt64;
end;

function TJSONObject.Get(const AName: string; ADefault: Double): Double;
var
  D: TJSONData;
begin
  D := Find(AName);
  if (D = nil) or (D.JSONType <> jtNumber) then
    Result := ADefault
  else
    Result := D.AsFloat;
end;

function TJSONObject.Get(const AName: string; ADefault: Boolean): Boolean;
var
  D: TJSONData;
begin
  D := Find(AName);
  if (D = nil) or (D.JSONType <> jtBoolean) then
    Result := ADefault
  else
    Result := D.AsBoolean;
end;

function TJSONObject.Need(const AName: string): TJSONData;
begin
  Result := Find(AName);
  if Result = nil then
    raise EJSON.CreateFmt('no member "%s"', [AName]);
end;

function TJSONObject.GetStrings(const AName: string): string;
begin
  Result := Need(AName).AsString;
end;

function TJSONObject.GetObjects(const AName: string): TJSONObject;
var
  D: TJSONData;
begin
  D := Need(AName);
  if D.JSONType <> jtObject then
    raise EJSON.CreateFmt('"%s" is not an object', [AName]);
  Result := TJSONObject(D);
end;

function TJSONObject.GetArrays(const AName: string): TJSONArray;
var
  D: TJSONData;
begin
  D := Need(AName);
  if D.JSONType <> jtArray then
    raise EJSON.CreateFmt('"%s" is not an array', [AName]);
  Result := TJSONArray(D);
end;

function TJSONObject.GetIntegers(const AName: string): Integer;
begin
  Result := Need(AName).AsInteger;
end;

function TJSONObject.GetFloats(const AName: string): Double;
begin
  Result := Need(AName).AsFloat;
end;

function TJSONObject.GetBooleans(const AName: string): Boolean;
begin
  Result := Need(AName).AsBoolean;
end;

function TJSONObject.Extract(const AName: string): TJSONData;
var
  I: Integer;
begin
  I := IndexOfName(AName);
  if I < 0 then
    Exit(nil);
  Result := TJSONData(FNames.Objects[I]);
  FNames.Delete(I);
end;

procedure TJSONObject.Delete(const AName: string);
var
  I: Integer;
begin
  I := IndexOfName(AName);
  if I >= 0 then
    Delete(I);
end;

procedure TJSONObject.Delete(AIndex: Integer);
begin
  TJSONData(FNames.Objects[AIndex]).Free;
  FNames.Delete(AIndex);
end;

procedure TJSONObject.Clear;
var
  I: Integer;
begin
  for I := 0 to FNames.Count - 1 do
    TJSONData(FNames.Objects[I]).Free;
  FNames.Clear;
end;

procedure TJSONObject.WriteTo(var S: string; AIndent: Integer; AOptions: TFormatOptions; APretty: Boolean);
var
  I: Integer;
  LLines: Boolean;
begin
  if FNames.Count = 0 then
  begin
    S := S + '{}';
    Exit;
  end;
  LLines := APretty and not (foSingleLineObject in AOptions);
  S := S + '{';
  for I := 0 to FNames.Count - 1 do
  begin
    if I > 0 then
    begin
      S := S + ',';
      if APretty and not LLines and not (foSkipWhiteSpace in AOptions) then
        S := S + ' ';
    end;
    if LLines then
      Newline(S, AIndent + 1);
    S := S + '"' + JSONEscape(FNames[I]) + '":';
    if APretty and not (foSkipWhiteSpace in AOptions) then
      S := S + ' ';
    TJSONData(FNames.Objects[I]).WriteTo(S, AIndent + 1, AOptions, APretty);
  end;
  if LLines then
    Newline(S, AIndent);
  S := S + '}';
end;

{ parsing }

type
  TJSONParser = class
  private
    S: string;
    P, N: Integer;
    procedure Fail(const AMsg: string);
    procedure Ws;
    function ParseValue(ADepth: Integer): TJSONData;
    function ParseString: string;
    function ParseObject(ADepth: Integer): TJSONObject;
    function ParseArray(ADepth: Integer): TJSONArray;
    function ParseNumber: TJSONNumber;
  end;

procedure TJSONParser.Fail(const AMsg: string);
begin
  raise EJSON.CreateFmt('JSON: %s at position %d', [AMsg, P]);
end;

procedure TJSONParser.Ws;
begin
  while (P <= N) and ((S[P] = ' ') or (S[P] = #9) or (S[P] = #10) or (S[P] = #13)) do
    Inc(P);
end;

function HexVal(C: Char): Integer;
begin
  case C of
    '0'..'9': Result := Ord(C) - 48;
    'a'..'f': Result := Ord(C) - 87;
    'A'..'F': Result := Ord(C) - 55;
  else
    Result := -1;
  end;
end;

{ code point V as its UTF-8 bytes, one per Char }
function Utf8Of(V: Cardinal): string;
begin
  if V < $80 then
    Result := Chr(V)
  else if V < $800 then
    Result := Chr($C0 or (V shr 6)) + Chr($80 or (V and $3F))
  else if V < $10000 then
    Result := Chr($E0 or (V shr 12)) + Chr($80 or ((V shr 6) and $3F)) + Chr($80 or (V and $3F))
  else
    Result := Chr($F0 or (V shr 18)) + Chr($80 or ((V shr 12) and $3F)) + Chr($80 or ((V shr 6) and $3F)) +
      Chr($80 or (V and $3F));
end;

function TJSONParser.ParseString: string;
var
  LStart, I, H: Integer;
  V, W: Cardinal;

  function Hex4: Cardinal;
  var
    K: Integer;
  begin
    Result := 0;
    if P + 3 > N then
      Fail('short \u escape');
    for K := 0 to 3 do
    begin
      H := HexVal(S[P + K]);
      if H < 0 then
        Fail('bad \u escape');
      Result := Result * 16 + Cardinal(H);
    end;
    Inc(P, 4);
  end;

begin
  Inc(P);   { the opening quote }
  LStart := P;
  while (P <= N) and (S[P] <> '"') and (S[P] <> '\') and (S[P] >= ' ') do
    Inc(P);
  Result := Copy(S, LStart, P - LStart);
  while P <= N do
  begin
    case S[P] of
      '"':
        begin
          Inc(P);
          Exit;
        end;
      '\':
        begin
          Inc(P);
          if P > N then
            Fail('unterminated string');
          case S[P] of
            '"', '\', '/': begin Result := Result + S[P]; Inc(P); end;
            'b': begin Result := Result + #8; Inc(P); end;
            'f': begin Result := Result + #12; Inc(P); end;
            'n': begin Result := Result + #10; Inc(P); end;
            'r': begin Result := Result + #13; Inc(P); end;
            't': begin Result := Result + #9; Inc(P); end;
            'u':
              begin
                Inc(P);
                V := Hex4;
                if (V >= $D800) and (V <= $DBFF) then
                begin
                  { a surrogate pair: the low half must follow }
                  if (P + 1 <= N) and (S[P] = '\') and (S[P + 1] = 'u') then
                  begin
                    Inc(P, 2);
                    W := Hex4;
                    if (W < $DC00) or (W > $DFFF) then
                      Fail('bad surrogate pair');
                    V := $10000 + ((V - $D800) shl 10) + (W - $DC00);
                  end
                  else
                    Fail('lone surrogate');
                end
                else if (V >= $DC00) and (V <= $DFFF) then
                  Fail('lone surrogate');
                Result := Result + Utf8Of(V);
              end;
          else
            Fail('bad escape');
          end;
        end;
    else
      if S[P] < ' ' then
        Fail('control character in a string');
      I := P;
      while (P <= N) and (S[P] <> '"') and (S[P] <> '\') and (S[P] >= ' ') do
        Inc(P);
      Result := Result + Copy(S, I, P - I);
    end;
  end;
  Fail('unterminated string');
end;

function TJSONParser.ParseNumber: TJSONNumber;
var
  LStart: Integer;

  procedure Digits;
  begin
    if (P > N) or not ((S[P] >= '0') and (S[P] <= '9')) then
      Fail('digit expected');
    while (P <= N) and (S[P] >= '0') and (S[P] <= '9') do
      Inc(P);
  end;

begin
  LStart := P;
  if S[P] = '-' then
    Inc(P);
  if (P < N) and (S[P] = '0') and (S[P + 1] >= '0') and (S[P + 1] <= '9') then
    Fail('leading zero');
  Digits;
  if (P <= N) and (S[P] = '.') then
  begin
    Inc(P);
    Digits;
  end;
  if (P <= N) and ((S[P] = 'e') or (S[P] = 'E')) then
  begin
    Inc(P);
    if (P <= N) and ((S[P] = '+') or (S[P] = '-')) then
      Inc(P);
    Digits;
  end;
  Result := TJSONNumber.CreateText(Copy(S, LStart, P - LStart));
end;

function TJSONParser.ParseObject(ADepth: Integer): TJSONObject;
var
  LName: string;
begin
  Result := TJSONObject.Create;
  try
    Inc(P);
    Ws;
    if (P <= N) and (S[P] = '}') then
    begin
      Inc(P);
      Exit;
    end;
    repeat
      Ws;
      if (P > N) or (S[P] <> '"') then
        Fail('member name expected');
      LName := ParseString;
      if Result.IndexOfName(LName) >= 0 then
        Fail('duplicate member "' + LName + '"');
      Ws;
      if (P > N) or (S[P] <> ':') then
        Fail('":" expected');
      Inc(P);
      Ws;
      Result.Add(LName, ParseValue(ADepth + 1));
      Ws;
      if P > N then
        Fail('unterminated object');
      if S[P] = ',' then
        Inc(P)
      else if S[P] = '}' then
      begin
        Inc(P);
        Exit;
      end
      else
        Fail('"," or "}" expected');
    until False;
  except
    Result.Free;
    raise;
  end;
end;

function TJSONParser.ParseArray(ADepth: Integer): TJSONArray;
begin
  Result := TJSONArray.Create;
  try
    Inc(P);
    Ws;
    if (P <= N) and (S[P] = ']') then
    begin
      Inc(P);
      Exit;
    end;
    repeat
      Ws;
      Result.Add(ParseValue(ADepth + 1));
      Ws;
      if P > N then
        Fail('unterminated array');
      if S[P] = ',' then
        Inc(P)
      else if S[P] = ']' then
      begin
        Inc(P);
        Exit;
      end
      else
        Fail('"," or "]" expected');
    until False;
  except
    Result.Free;
    raise;
  end;
end;

function TJSONParser.ParseValue(ADepth: Integer): TJSONData;
begin
  if ADepth > 512 then
    Fail('nested too deeply');
  Ws;
  if P > N then
    Fail('value expected');
  case S[P] of
    '{': Result := ParseObject(ADepth);
    '[': Result := ParseArray(ADepth);
    '"': Result := TJSONString.Create(ParseString);
    '-', '0'..'9': Result := ParseNumber;
    't':
      if Copy(S, P, 4) = 'true' then
      begin
        Inc(P, 4);
        Result := TJSONBoolean.Create(True);
      end
      else
        Result := nil;
    'f':
      if Copy(S, P, 5) = 'false' then
      begin
        Inc(P, 5);
        Result := TJSONBoolean.Create(False);
      end
      else
        Result := nil;
    'n':
      if Copy(S, P, 4) = 'null' then
      begin
        Inc(P, 4);
        Result := TJSONNull.Create;
      end
      else
        Result := nil;
  else
    Result := nil;
  end;
  if Result = nil then
    Fail('value expected');
end;

function GetJSON(const AText: string): TJSONData;
var
  LParser: TJSONParser;
begin
  LParser := TJSONParser.Create;
  try
    LParser.S := AText;
    LParser.N := Length(AText);
    LParser.P := 1;
    Result := LParser.ParseValue(0);
    LParser.Ws;
    if LParser.P <= LParser.N then
    begin
      Result.Free;
      LParser.Fail('text after the value');
    end;
  finally
    LParser.Free;
  end;
end;

end.
