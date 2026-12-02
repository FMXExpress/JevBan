(* Compiler settings shared by every unit, for Free Pascal and Delphi.

   Free Pascal: Delphi mode, with long (AnsiString) strings.
   Delphi: has no mode switch; it names Windows MSWINDOWS, so WINDOWS is
   defined here for the {$IFDEF WINDOWS} branches written for Free Pascal.

   Text is handled as bytes on both compilers: a string holds one byte per
   Char. In Delphi, where Char is two bytes, the byte value sits in the low
   half; Ban.Compat converts at the edges (files, HTTP, processes). *)

{$IFDEF FPC}
  {$mode delphi}{$H+}
{$ELSE}
  {$IFDEF MSWINDOWS}{$DEFINE WINDOWS}{$ENDIF}
  {$WARN IMPLICIT_STRING_CAST OFF}
  {$WARN IMPLICIT_STRING_CAST_LOSS OFF}
  {$WARN WIDECHAR_REDUCED OFF}
  {$WARN SYMBOL_PLATFORM OFF}
  {$WARN UNIT_PLATFORM OFF}
  {$POINTERMATH ON}   { P[I] on typed pointers, as Free Pascal allows }
{$ENDIF}
