#!/usr/bin/env python3
"""Catch the Swift 6 / SwiftUI mistakes that compile nowhere but a macOS runner.

``parse-swift.sh`` stops before name resolution, so everything below is invisible to it — and the
package build never sees the app target at all. Every pattern here is one that has actually failed
a Mac run, and a Mac run takes many minutes to answer what a scan answers in a second.

Heuristics, not a compiler. They are deliberately narrow, and each errs towards missing a real
problem rather than flagging a good line: the Mac run is still the real check, so a miss costs one
run while a false positive blocks work every time it fires.

Add a check when a Mac run fails for a reason a scan could have found.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

TYPE_DECLARATION = re.compile(r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:public |internal |private |fileprivate |final |open )*(?:class|struct|enum|actor|extension)\b")
#: A generic type's own declaration line — the `<` sits between the type's name and its body,
#: never inside an inheritance clause or a following `where`, so this is enough to tell a generic
#: declaration from a plain one without parsing the parameter list itself.
GENERIC_TYPE_DECLARATION = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:public |internal |private |fileprivate |final |open )*"
    r"(?:class|struct|enum|actor)\s+\w+\s*<"
)
#: `static let` is always stored; `static var NAME ... =` is too — Swift's computed-property
#: syntax never has an `=` after the type, only a `{ get ... }`/`{ get set }` block, so requiring
#: the `=` is what tells a stored declaration from a computed one without parsing the body.
STORED_STATIC = re.compile(r"^\s*(?:public |internal |private |fileprivate )?static (?:let|var) [A-Za-z_]\w*\s*(?::[^={]*)?=")
STORED_STATIC_VAR = re.compile(r"^\s*(?:public |internal |private |fileprivate )?static var [A-Za-z_]\w*\s*(?::[^={]*)?=")
#: A `static let`/`static var` declaration, `let` included — unlike `STORED_STATIC_VAR` above,
#: which only cares about mutable state, this one flags an *immutable* static too: the type, not
#: the mutability, is what Swift 6 strict concurrency objects to.
STATIC_LET_OR_VAR = re.compile(r"^\s*(?:public |internal |private |fileprivate )?static (?:let|var)\s+[A-Za-z_]\w*")
#: A declared type carrying `Any` inside a collection literal's brackets (`[String: Any]`,
#: `[Any]`, `[AnyHashable: Any]`) — `Any` is not `Sendable`, and neither is a collection of it.
STATIC_ANY_COLLECTION_TYPE = re.compile(r":\s*\[[^\]\n]*\bAny\b[^\]\n]*\]")
#: A Foundation formatter initializer — none of these three are `Sendable` either, and a
#: `static let formatter = DateFormatter()` is the single most common shape this takes.
STATIC_FORMATTER_INIT = re.compile(r"\b(?:ISO8601DateFormatter|DateFormatter|NumberFormatter)\(\)")
#: A function-type arrow inside a stored static's own type annotation — `(Foo) -> Bar`, bare or
#: inside a collection (`[(Foo) -> Bar]`), is not `Sendable` unless the closure type itself is
#: marked `@Sendable`. Anchored after the `:` so an unrelated `->` elsewhere on the line (a
#: trailing closure argument to the initializer, say) is not what is being matched.
STATIC_CLOSURE_TYPE = re.compile(r":\s*[^={}\n]*\([^()]*\)\s*->")
SHADOWED_WRAPPER = re.compile(r"^\s*(?:public |internal |private |fileprivate )?(?:enum|struct|class|actor) (State|Binding|Environment|Namespace|Observable)\s*[:{]")
AMBIGUOUS_PAIR = re.compile(r"(?:width|x|dx): \.[A-Za-z]\w*, (?:height|y|dy): \.[A-Za-z]\w*")
#: `||`, `&&` and `??` all take their right-hand operand as a plain, synchronous `@autoclosure`
#: — never `async` — so an `await` reaching into it is always rejected, whether written directly
#: after the operator (the direct form) or, as in the one real instance of this, a single
#: leading `await` whose scope was meant to cover the whole expression (the indirect form: a
#: call with no `await` of its own sits right after the operator). `(?:await\s+)?` covers both
#: in one pattern; the call immediately after the operator with no preceding `await` anywhere on
#: the line is deliberately not matched on its own — a bare `x || someSyncCall()` is completely
#: ordinary, so the caller below only applies this pattern to a line that already has an `await`
#: somewhere on it.
AWAIT_ACROSS_AUTOCLOSURE_OPERATOR = re.compile(r"(?:\|\||&&|\?\?)\s*(?:await\s+)?[\w.?!]*\(")
ISOLATED_STATIC = re.compile(r"^\s*(?:public |internal |private |fileprivate )?static (?:let|var) ([A-Za-z_]\w*)\b")
DETACHED_TASK = re.compile(r"\bTask\.detached\b")
#: A one-line `guard ... else { return ... }` — the shape that disqualifies a following `switch`
#: from the compiler's implicit-return-expression inference, since that only applies when the
#: `switch`/`if` is the *sole* statement of the enclosing body.
GUARD_ELSE_RETURN = re.compile(r"^\s*guard\b.*\belse\s*\{\s*return\b")
SWITCH_STATEMENT = re.compile(r"^\s*switch\b")
#: A `case`/`default` whose body sits on the same line — the only shape this check can read
#: without a parser, and also the shape every real instance of this bug has taken.
CASE_SAME_LINE_BODY = re.compile(r"^\s*(?:case\b[^:]*|default)\s*:\s*(\S.*)$")
#: `nonisolated(unsafe)` is a property qualifier, not a function opting out of actor isolation —
#: the negative lookahead is what keeps it out of this match.
NONISOLATED_FUNC = re.compile(r"\bnonisolated(?!\()\b.*\bfunc\b")

#: Main-thread-only UIKit surface, as textual fragments rather than full type signatures — narrow
#: on purpose, matching `IMPLICITLY_ISOLATED_BASE`'s own shape, so a hit is a real access rather
#: than a coincidental substring.
UIKIT_MAIN_THREAD_ONLY = re.compile(
    r"UIApplication\.shared"
    r"|UIPasteboard\.general"
    r"|\.becomeFirstResponder\("
    r"|\.resignFirstResponder\("
    r"|\.present\("
    r"|\.dismiss\("
    r"|\bUICollectionView\b"
    r"|\bUIScrollView\b"
    r"|\bUINotificationFeedbackGenerator\b"
)


#: Inheriting from one of these carries main-actor isolation with no annotation in sight — the
#: SDK declares them `@MainActor`. A `UIViewController` subclass's statics are isolated and legal,
#: and reporting them is the false positive that makes a check like this get ignored.
IMPLICITLY_ISOLATED_BASE = re.compile(r":\s*(?:[\w.]+\s*,\s*)*(?:UI[A-Z]\w*|NS[A-Z]\w*View\w*)\b")


def main_actor_line_numbers(lines: list[str]) -> set[int]:
    """Line numbers covered by a main-actor-isolated *type*.

    A static inside one is actor-isolated and legal. Isolation has to be attributed to the type
    rather than merely present in the file: `@MainActor` on a single method — which is how it
    usually appears in an `AppIntent` — isolates nothing about the type's statics, and treating the
    whole file as safe there is what let an earlier version of this check miss the very error it
    was written for.

    Scoping is by indentation rather than by brace matching, which is enough for the one question
    being asked and does not need a parser.
    """
    covered: set[int] = set()
    for index, line in enumerate(lines):
        isolated_here = "@MainActor" in line
        inherits = TYPE_DECLARATION.match(line) and IMPLICITLY_ISOLATED_BASE.search(line)
        if not isolated_here and not inherits:
            continue
        # The declaration is on this line, or on the next non-blank one.
        declaration = index if TYPE_DECLARATION.match(line) else None
        if declaration is None:
            for lookahead in range(index + 1, min(index + 4, len(lines))):
                if not lines[lookahead].strip():
                    continue
                if TYPE_DECLARATION.match(lines[lookahead]):
                    declaration = lookahead
                break
        if declaration is None:
            continue
        indent = len(lines[declaration]) - len(lines[declaration].lstrip())
        # A long inheritance list wraps, and the opening brace then sits on its own line at the
        # declaration's own indent — which the scope walk below would read as the end of the type
        # before it has seen any of it. Find the brace first and scope from there.
        opening = declaration
        while opening < len(lines) and "{" not in lines[opening]:
            opening += 1
            if opening - declaration > 8:
                opening = declaration
                break
        for cursor in range(opening + 1, len(lines)):
            body = lines[cursor]
            if body.strip() and (len(body) - len(body.lstrip())) <= indent:
                break
            covered.add(cursor)
    return covered


def detached_reads_of_isolated_statics(lines: list[str], isolated: set[int]) -> list[tuple[int, str, str]]:
    """A static declared inside a main-actor type, read from inside `Task.detached`.

    The static is isolated to that actor, so the detached body cannot touch it — and the error
    names the *use*, several lines from the declaration that caused it. Everything else in the
    body is usually a `Sendable` snapshot taken deliberately, which is what makes the one
    unsnapshotted name easy to miss when reading.

    Scoped by indentation like the rest of this file. Only names declared in this same file count,
    so a static reached through a type prefix is not considered — that form is qualified and reads
    as remote, which is exactly when nobody needs a reminder.
    """
    names = {
        match.group(1)
        for index, line in enumerate(lines)
        if index in isolated and (match := ISOLATED_STATIC.match(line)) and "nonisolated" not in line
    }
    if not names:
        return []

    findings: list[tuple[int, str, str]] = []
    for index, line in enumerate(lines):
        if not DETACHED_TASK.search(line):
            continue
        indent = len(line) - len(line.lstrip())
        for cursor in range(index + 1, len(lines)):
            body = lines[cursor]
            if body.strip() and (len(body) - len(body.lstrip())) <= indent:
                break
            for name in names:
                if re.search(rf"(?<![.\w]){re.escape(name)}\b", body):
                    findings.append((
                        cursor + 1, body.strip(),
                        f"'{name}' is a static on a main-actor-isolated type and cannot be read "
                        "from a detached task — move it to file scope, or snapshot it before the task",
                    ))
    return findings


def nonisolated_uikit_access(lines: list[str]) -> list[tuple[int, str, str]]:
    """UIKit touched directly inside a function that opted out of actor isolation.

    `nonisolated func` is legitimate — it is how a delegate callback satisfies a protocol
    requirement that is not itself `@MainActor` — but the body then runs off the main actor
    unless it explicitly hops back (`await MainActor.run { ... }`), and a UIKit call written
    directly in that body raises "Call must be made on main thread" only at runtime, never at
    compile time.

    Textual and single-file, scoped by indentation like the rest of this module: it catches a
    UIKit call written directly in the nonisolated function's own body, and misses one reached
    through a plain helper two calls deep — the same limit `detached_reads_of_isolated_statics`
    already accepts for its own narrower case.
    """
    findings: list[tuple[int, str, str]] = []
    for index, line in enumerate(lines):
        if not NONISOLATED_FUNC.search(line):
            continue
        indent = len(line) - len(line.lstrip())
        opening = index
        while opening < len(lines) and opening - index <= 10 and "{" not in lines[opening]:
            opening += 1
        if opening >= len(lines) or "{" not in lines[opening]:
            # No body found within the lookahead — a protocol requirement with no
            # implementation, most likely. Nothing to scope, so nothing to scan.
            continue
        for cursor in range(opening + 1, len(lines)):
            body = lines[cursor]
            if body.strip() and (len(body) - len(body.lstrip())) <= indent:
                break
            match = UIKIT_MAIN_THREAD_ONLY.search(body)
            if match:
                findings.append((
                    cursor + 1, body.strip(),
                    f"'{match.group(0)}' is main-thread-only UIKit, called directly inside a "
                    "'nonisolated' function — hop to the main actor first "
                    "(await MainActor.run { ... })",
                ))
    return findings


def switch_after_guard_missing_return(lines: list[str]) -> list[tuple[int, str, str]]:
    """A `switch` right after a one-line `guard ... else { return ... }`, with a case whose
    same-line body has no `return`.

    `if`/`switch` as an expression only omits `return` when it is the *whole* body of the
    function/property/closure it sits in — a preceding `guard` makes it the second statement, and
    every case then needs an explicit `return` again. The error ("missing return in getter
    expected to return '...'") is a plain type error, so neither `parse-swift.sh` (stops before
    type checking) nor the package build (this shape lives only in the app target) can see it —
    a Mac run is the first thing that does.

    Narrow on purpose: it only reads a case whose body sits on the same line as the `case`, which
    is the shape every real instance of this bug has taken. A case whose body is indented
    on the following line is not read at all, rather than risk misreading its indentation as a
    return.
    """
    findings: list[tuple[int, str, str]] = []
    for index, line in enumerate(lines):
        if not GUARD_ELSE_RETURN.match(line):
            continue
        indent = len(line) - len(line.lstrip())
        cursor = index + 1
        while cursor < len(lines) and not lines[cursor].strip():
            cursor += 1
        if cursor >= len(lines):
            continue
        candidate = lines[cursor]
        if (len(candidate) - len(candidate.lstrip())) != indent or not SWITCH_STATEMENT.match(candidate):
            continue
        for body_index in range(cursor + 1, len(lines)):
            body = lines[body_index]
            if not body.strip():
                continue
            # Strictly less than, not `<=`: a `case` label conventionally sits at the same
            # indent as its `switch`, which in turn sits at the same indent as the `guard`
            # above it — so `<=` would exit before ever reading a case.
            if (len(body) - len(body.lstrip())) < indent:
                break
            match = CASE_SAME_LINE_BODY.match(body)
            if match and not re.search(r"\b(?:return|break|continue|throw|fatalError)\b", match.group(1)):
                findings.append((
                    body_index + 1, body.strip(),
                    "this switch follows a guard, so it is not the sole statement of its body — "
                    "add 'return' (implicit-return switch expressions only apply when the switch "
                    "is the whole body)",
                ))
    return findings


#: A user-declared function returning `Never` (optionally `async`) — excludes stdlib idioms like
#: `fatalError`/`preconditionFailure` by construction, since those are never declared locally.
NEVER_RETURNING_FUNC = re.compile(r"\bfunc\s+([A-Za-z_]\w*)\s*\([^)]*\)\s*(?:async\s+)?->\s*Never\b")
#: A one-line guard whose else-branch returns a call, capturing the called name.
GUARD_ELSE_RETURN_CALL = re.compile(r"^\s*guard\b.*\belse\s*\{\s*return\s+(?:await\s+)?([A-Za-z_]\w*)\(")


def guard_else_returns_never_call(lines: list[str]) -> list[tuple[int, str, str]]:
    """A one-line `guard ... else { return await name() }` where `name` is declared `-> Never`.

    Inside an async closure whose result type is pinned externally to `Void` (a stored property's
    closure type, say, rather than inferred from the closure's own body), Swift can reject
    unifying `Never` with `Void` here — "cannot convert value of type 'Never' to closure result
    type 'Void'" — even though the identical call works as the last statement of an ordinary
    function (the blessed `return fatalError()` idiom). `parse-swift.sh` stops before type
    checking and the package build never sees the app target, so neither catches this; only a Mac
    run does. The fix: call it as its own statement followed by a plain `return`, and type the
    function `-> Void` even though it never actually returns.
    """
    never_funcs = {match.group(1) for line in lines if (match := NEVER_RETURNING_FUNC.search(line))}
    if not never_funcs:
        return []
    findings: list[tuple[int, str, str]] = []
    for index, line in enumerate(lines):
        match = GUARD_ELSE_RETURN_CALL.match(line)
        if match and match.group(1) in never_funcs:
            findings.append((
                index + 1, line.strip(),
                f"'{match.group(1)}' returns 'Never' — 'return await {match.group(1)}()' inside a "
                "guard's else can fail to convert to an enclosing closure's 'Void' result; call it "
                "as its own statement followed by 'return', and type it '-> Void' instead",
            ))
    return findings


#: An `NSObjectProtocol?` stored property — the token `NotificationCenter.addObserver` hands
#: back.
OBSERVER_TOKEN_PROPERTY = re.compile(r"\bvar\s+([A-Za-z_]\w*)\s*:\s*NSObjectProtocol\?")
DEINIT_OPEN = re.compile(r"^\s*deinit\s*\{")


def unmarked_observer_token_read_in_deinit(
    lines: list[str], isolated: set[int]
) -> list[tuple[int, str, str]]:
    """An `NSObjectProtocol?` observer token read inside `deinit` without `nonisolated(unsafe)`.

    `NSObjectProtocol` is not `Sendable`, so a `deinit` on a main-actor-isolated type — always
    nonisolated itself, even though the class around it is `@MainActor` — cannot read a stored
    property of that type at all: "cannot access property '...' with a non-Sendable type '(any
    NSObjectProtocol)?' from nonisolated deinit". Neither `parse-swift.sh` nor the package build
    can see this (Sendable checking is part of full type checking, and this shape lives only in
    the app target), so a Mac run is the first thing that does. The fix is
    `nonisolated(unsafe)`, safe when the property is written once on the main actor during setup
    and read once at deallocation, when nothing else holds a reference.

    Gated on `main_actor_line_numbers`: a plain, non-isolated class has no isolation boundary for
    its own `deinit` to cross, so the same read there is not an error — flagging it anyway is
    exactly the false positive that makes a check like this stop being trusted.

    Single-file and textual: it does not follow a token into a helper `deinit` calls, only one
    read directly in the `deinit` body itself.
    """
    findings: list[tuple[int, str, str]] = []
    unmarked = {
        match.group(1) for line in lines
        if (match := OBSERVER_TOKEN_PROPERTY.search(line)) and "nonisolated(unsafe)" not in line
    }
    if not unmarked:
        return findings
    for index, line in enumerate(lines):
        if not DEINIT_OPEN.match(line) or index not in isolated:
            continue
        indent = len(line) - len(line.lstrip())
        for cursor in range(index + 1, len(lines)):
            body = lines[cursor]
            if body.strip() and (len(body) - len(body.lstrip())) <= indent:
                break
            for name in unmarked:
                if re.search(rf"\b{re.escape(name)}\b", body):
                    findings.append((
                        cursor + 1, body.strip(),
                        f"'{name}' is an unmarked 'NSObjectProtocol?' read from nonisolated "
                        "deinit — declare it 'private nonisolated(unsafe) var' instead",
                    ))
    return findings


def stored_static_in_generic_type(lines: list[str]) -> list[tuple[int, str, str]]:
    """A `static let`/`static var` declared directly inside a generic type.

    Swift rejects this outright — "static stored properties not supported in generic types" — a
    plain type error with no Sendable/actor reasoning behind it, so `parse-swift.sh` (stops
    before type checking) cannot see it and neither can the package build (this shape lives only
    in the app target, which compiles nowhere but a Mac).

    Scoped by indentation like the rest of this file — a nested non-generic type declared inside
    the generic one would be misread as still being in scope, which is the same narrowing every
    other check here already accepts in exchange for staying a regex rather than a parser.
    """
    findings: list[tuple[int, str, str]] = []
    for index, line in enumerate(lines):
        if not GENERIC_TYPE_DECLARATION.match(line):
            continue
        indent = len(line) - len(line.lstrip())
        opening = index
        while opening < len(lines) and "{" not in lines[opening]:
            opening += 1
            if opening - index > 8:
                opening = index
                break
        for cursor in range(opening + 1, len(lines)):
            body = lines[cursor]
            if body.strip() and (len(body) - len(body.lstrip())) <= indent:
                break
            if STORED_STATIC.match(body):
                findings.append((
                    cursor + 1, body.strip(),
                    "stored 'static let'/'static var' is not allowed inside a generic type — move it "
                    "to a non-generic type or file scope",
                ))
    return findings


#: A file-scoped `private`/`fileprivate` type declaration — the shape whose name a wider-access
#: property elsewhere in the same file must not expose without matching that access itself.
PRIVATE_TOP_LEVEL_TYPE = re.compile(
    r"^(?:private|fileprivate)\s+(?:final\s+)?(?:class|struct|enum|actor)\s+([A-Za-z_]\w*)"
)
#: A stored property with an explicit type — `modifiers` captures everything before `var`/`let`
#: (attributes, access level, `weak`/`unowned`/`lazy`/`static`), so a later check can tell "this
#: declaration already restricts itself" from "this declaration needs to" without re-parsing.
PROPERTY_DECLARATION = re.compile(
    r"^\s*(?P<modifiers>(?:@\w+(?:\([^)]*\))?\s+)*"
    r"(?:public\s+|internal\s+|open\s+|private\s+|fileprivate\s+)*"
    r"(?:weak\s+|unowned(?:\([^)]*\))?\s+|lazy\s+|static\s+|final\s+)*)"
    r"(?:var|let)\s+[A-Za-z_]\w*\s*:\s*(?P<type>[A-Za-z_]\w*)\??"
)


def private_type_used_too_widely(lines: list[str]) -> list[tuple[int, str, str]]:
    """A stored property typed with a file-private type, declared with no access modifier of its
    own — so it defaults to `internal`, or states `internal`/`public` explicitly.

    Swift rejects this outright: "property must be declared fileprivate because its type uses a
    private type" — a plain access-control error with no Sendable/actor reasoning, invisible to
    `parse-swift.sh` (stops before type checking) and to the package build (the shape lives only
    in the app target, which compiles nowhere but a Mac).

    Skips a declaration lexically inside the private type's OWN body — a member there needs no
    explicit modifier to reference its own enclosing type. Scoped by indentation like the rest of
    this file.
    """
    private_types: dict[str, int] = {}
    for index, line in enumerate(lines):
        match = PRIVATE_TOP_LEVEL_TYPE.match(line)
        if match:
            private_types[match.group(1)] = index
    if not private_types:
        return []

    own_body: set[int] = set()
    for declared_at in private_types.values():
        indent = len(lines[declared_at]) - len(lines[declared_at].lstrip())
        opening = declared_at
        while opening < len(lines) and "{" not in lines[opening]:
            opening += 1
            if opening - declared_at > 4:
                opening = declared_at
                break
        for cursor in range(opening + 1, len(lines)):
            body = lines[cursor]
            if body.strip() and (len(body) - len(body.lstrip())) <= indent:
                break
            own_body.add(cursor)

    findings: list[tuple[int, str, str]] = []
    for index, line in enumerate(lines):
        if index in own_body:
            continue
        match = PROPERTY_DECLARATION.match(line)
        if not match:
            continue
        type_name = match.group("type")
        if type_name not in private_types:
            continue
        modifiers = match.group("modifiers")
        if "private" in modifiers or "fileprivate" in modifiers:
            continue
        findings.append((
            index + 1, line.strip(),
            f"'{type_name}' is a private type here, so this property must itself be declared "
            "'fileprivate' (or 'private') — Swift rejects exposing a private type through a "
            "wider-access member",
        ))
    return findings



#: A declaration typed as a `@Sendable` function, with an `=` and nothing after it on the line.
SENDABLE_FUNCTION_BINDING = re.compile(r"^\s*(?:let|var)\s+\w+\s*:\s*@Sendable\b.*=\s*$")


def ternary_of_closures_into_sendable(lines: list[str]) -> list[tuple[int, str, str]]:
    """A `@Sendable` function value chosen by `cond ? { … } : { … }`.

    Inside a main-actor context each closure literal of the ternary is inferred before the
    declared type reaches it, so it is main-actor isolated and not Sendable, and the conversion is
    refused ("converting non-Sendable function value to '@Sendable …' may introduce data races").
    Assign each closure in its own branch of an `if`, or mark the literals `@Sendable`.
    """
    findings: list[tuple[int, str, str]] = []
    for index, line in enumerate(lines):
        if not SENDABLE_FUNCTION_BINDING.match(line):
            continue
        following = " ".join(lines[index + 1 : index + 3])
        if "? {" in following and "@Sendable" not in following:
            findings.append((
                index + 1, line.strip(),
                "a ternary between closure literals is inferred before the @Sendable type applies — "
                "assign each closure in its own if/else branch, or write '{ @Sendable … }'",
            ))
    return findings

def check(path: Path) -> list[tuple[int, str, str]]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    isolated = main_actor_line_numbers(lines)
    findings: list[tuple[int, str, str]] = detached_reads_of_isolated_statics(lines, isolated)
    findings.extend(nonisolated_uikit_access(lines))
    findings.extend(switch_after_guard_missing_return(lines))
    findings.extend(unmarked_observer_token_read_in_deinit(lines, isolated))
    findings.extend(stored_static_in_generic_type(lines))
    findings.extend(private_type_used_too_widely(lines))
    findings.extend(guard_else_returns_never_call(lines))
    findings.extend(ternary_of_closures_into_sendable(lines))

    for index, line in enumerate(lines):
        if STORED_STATIC_VAR.match(line) and index not in isolated and "nonisolated(unsafe)" not in line:
            findings.append((
                index + 1, line.strip(),
                "stored 'static var' is global mutable state under Swift 6 — make it computed "
                "({ ... }), a 'static let', or 'nonisolated(unsafe)'",
            ))
        if SHADOWED_WRAPPER.match(line):
            findings.append((
                index + 1, line.strip(),
                "a type named after a SwiftUI property wrapper shadows it in this scope — rename it",
            ))
        if AMBIGUOUS_PAIR.search(line):
            findings.append((
                index + 1, line.strip(),
                "both members inferred leaves the literal's type ambiguous — name it "
                "(CGFloat.greatestFiniteMagnitude)",
            ))
        if "await" in line and AWAIT_ACROSS_AUTOCLOSURE_OPERATOR.search(line):
            findings.append((
                index + 1, line.strip(),
                "the right side of '||'/'&&'/'??' is a synchronous autoclosure, which cannot "
                "suspend — await the call in its own statement before combining it, rather than "
                "a single leading 'await' or one written directly after the operator",
            ))
        if (
            STATIC_LET_OR_VAR.match(line)
            and index not in isolated
            and "nonisolated(unsafe)" not in line
            and (STATIC_ANY_COLLECTION_TYPE.search(line) or STATIC_FORMATTER_INIT.search(line))
        ):
            findings.append((
                index + 1, line.strip(),
                "a static 'Any'-containing collection or Foundation formatter "
                "(ISO8601DateFormatter/DateFormatter/NumberFormatter) is not Sendable — Swift 6 "
                "strict concurrency rejects it as global state; make it computed ({ ... }), or "
                "isolate the type to @MainActor",
            ))
        if (
            STORED_STATIC.match(line)
            and index not in isolated
            and "nonisolated(unsafe)" not in line
            and "@Sendable" not in line
            and STATIC_CLOSURE_TYPE.search(line)
        ):
            findings.append((
                index + 1, line.strip(),
                "a stored static's closure type (bare, or inside a collection) is not Sendable "
                "unless marked — add '@Sendable' to the closure type itself "
                "([@Sendable (Foo) -> Bar], not [(Foo) -> Bar]), or isolate the type to @MainActor",
            ))
    return findings


def main() -> int:
    targets = [Path(arg) for arg in sys.argv[1:]] or [
        ROOT / "Inkluse",
        ROOT / "InkluseKit/Sources",
    ]
    files = sorted(f for target in targets for f in target.rglob("*.swift"))
    if not files:
        print(f"no Swift files under {', '.join(str(t) for t in targets)}", file=sys.stderr)
        return 1

    total = 0
    for path in files:
        for line_number, source, message in check(path):
            total += 1
            print(f"::error file={path},line={line_number}::{message}")
            print(f"  {path}:{line_number}: {source}")

    if total:
        print(f"\n{total} known Swift 6 / SwiftUI trap(s) — each of these has failed a Mac run before")
        return 1
    print(f"no known Swift 6 / SwiftUI traps in {len(files)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
