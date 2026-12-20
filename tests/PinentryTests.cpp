// SPDX-License-Identifier: GPL-3.0-or-later
// pinentry-bsecret's Assuan session (src/cli/Pinentry.*) with a fake asker: the conversations gpg-agent 2.4.9
// held with a pinentry (findings/bsecret-askpass-agent-20261219/pinentry.log), answers and refusals.
#include "cli/Pinentry.hpp"

#include <doctest/doctest.h>

#include <deque>
#include <string>
#include <vector>

using namespace bsecret;
using namespace bsecret::proto;
using namespace bsecret::pinentry;

namespace {

struct Asked
{
    AskKind kind;
    std::string title, description, prompt, ok, cancel, reported;
};

// A Session whose asker answers from a script and records each question; its output in one string.
struct Rig
{
    std::deque<Result<Answer>> script;
    std::vector<Asked> asked;
    std::string out;
    std::string kept; // the answer bytes, alive for the whole test
    Session session{ [this](const AskRequest &r) -> Result<Answer> {
                        asked.push_back({ r.kind, std::string(r.title), std::string(r.description),
                                          std::string(r.prompt), std::string(r.ok), std::string(r.cancel),
                                          std::string(r.reported) });
                        if (script.empty())
                            return fail(Errc::Policy);
                        auto next = script.front();
                        script.pop_front();
                        return next;
                    },
                     [this](ByteView b) { out.append(reinterpret_cast<const char *>(b.data()), b.size()); } };

    Answer yes(std::string_view value)
    {
        kept = value;
        return Answer{ true, view(kept) };
    }
    std::string run(std::initializer_list<std::string_view> lines)
    {
        out.clear();
        for (std::string_view l : lines)
            session.line(l);
        return out;
    }
};

} // namespace

TEST_CASE("gpg-agent's unlock conversation: options, GETINFO, SETDESC, GETPIN -> a D line")
{
    Rig rig;
    rig.session.greet();
    CHECK(rig.out == "OK Pleased to meet you\n");
    rig.script.push_back(rig.yes("hunter2"));
    const std::string out = rig.run({
            "OPTION no-grab",
            "OPTION ttytype=xterm-256color",
            "OPTION allow-external-password-cache",
            "OPTION default-ok=_OK",
            "OPTION owner=625084/1000 dragon",
            "GETINFO flavor",
            "GETINFO version",
            "GETINFO ttyinfo",
            "GETINFO pid",
            "SETKEYINFO n/903ECD96B52194DE0EB036E165754410FF24C2DF",
            "SETDESC Please enter the passphrase to unlock the OpenPGP secret key:%0A%22Probe "
            "<probe@example.invalid>%22%0A",
            "SETPROMPT Passphrase:",
            "GETPIN",
    });
    CHECK(out.starts_with("OK\nOK\nOK\nOK\nOK\nD bsecret\nOK\nD "));
    CHECK(out.find("\nOK\nOK\nD ") != std::string::npos); // ttyinfo: OK without data, then the pid
    CHECK(out.ends_with("OK\nOK\nOK\nD hunter2\nOK\n"));
    REQUIRE(rig.asked.size() == 1);
    CHECK(rig.asked[0].kind == AskKind::Secret);
    CHECK(rig.asked[0].description
          == "Please enter the passphrase to unlock the OpenPGP secret key:\n\"Probe <probe@example.invalid>\"\n");
    CHECK(rig.asked[0].prompt == "Passphrase:");
    CHECK(rig.asked[0].reported == "process 625084 (uid 1000) on dragon");
    CHECK(rig.run({ "BYE" }) == "OK closing connection\n");
    CHECK_FALSE(rig.session.line("BYE"));
}

TEST_CASE("A new passphrase: SETREPEAT makes it a NewSecret and the answer carries S PIN_REPEATED")
{
    Rig rig;
    rig.script.push_back(rig.yes("new"));
    const std::string out = rig.run({ "SETREPEATERROR does not match - try again", "SETREPEATOK Passphrases match.",
                                      "SETREPEAT Repeat:", "GETPIN" });
    CHECK(out == "OK\nOK\nOK\nD new\nS PIN_REPEATED\nOK\n");
    REQUIRE(rig.asked.size() == 1);
    CHECK(rig.asked[0].kind == AskKind::NewSecret);
    rig.script.push_back(rig.yes("again"));
    CHECK(rig.run({ "GETPIN" }) == "D again\nOK\n"); // SETREPEAT lasts for one GETPIN
    CHECK(rig.asked[1].kind == AskKind::Secret);
}

TEST_CASE("CONFIRM with gpg-agent's labels; cancel, no, and an unavailable B.Secret")
{
    Rig rig;
    rig.script.push_back(Answer{ true, {} });
    CHECK(rig.run({ "SETDESC Warning: You have entered an insecure passphrase.", "SETOK Take this one anyway",
                    "SETCANCEL Enter new passphrase", "CONFIRM" })
          == "OK\nOK\nOK\nOK\n");
    CHECK(rig.asked.back().kind == AskKind::Confirm);
    CHECK(rig.asked.back().ok == "Take this one anyway");
    CHECK(rig.asked.back().cancel == "Enter new passphrase");

    rig.script.push_back(Answer{ false, {} });
    CHECK(rig.run({ "CONFIRM" }) == "ERR 83886194 Not confirmed <Pinentry>\n");
    rig.script.push_back(Answer{ false, {} });
    CHECK(rig.run({ "CONFIRM --one-button" }) == "OK\n"); // a message: any answer is OK
    CHECK(rig.asked.back().kind == AskKind::Message);
    rig.script.push_back(Answer{ false, {} });
    CHECK(rig.run({ "GETPIN" }) == "ERR 83886179 Operation cancelled <Pinentry>\n");
    rig.script.push_back(fail(Errc::System, 111)); // no broker
    CHECK(rig.run({ "GETPIN" }) == "ERR 83886081 General error <Pinentry>\n");
    rig.script.push_back(Answer{ true, {} });
    CHECK(rig.run({ "MESSAGE" }) == "OK\n");
}

TEST_CASE("SETERROR is shown once above the description; labels lose their mnemonics; RESET forgets")
{
    Rig rig;
    rig.script.push_back(rig.yes("a"));
    rig.script.push_back(rig.yes("b"));
    rig.run({ "SETDESC desc", "SETERROR Bad passphrase (try 2 of 3)", "SETOK _OK", "SETCANCEL __Cancel", "GETPIN",
              "GETPIN" });
    REQUIRE(rig.asked.size() == 2);
    CHECK(rig.asked[0].description == "Bad passphrase (try 2 of 3)\n\ndesc");
    CHECK(rig.asked[1].description == "desc");
    CHECK(rig.asked[0].ok == "OK");
    CHECK(rig.asked[0].cancel == "_Cancel");
    rig.script.push_back(rig.yes("c"));
    rig.run({ "OPTION owner=1/2 h", "RESET", "GETPIN" });
    CHECK(rig.asked[2].description.empty());
    CHECK(rig.asked[2].ok.empty());
    CHECK(rig.asked[2].reported.empty());
}

TEST_CASE("The D line escapes %, CR and LF; unknown commands, comments, long lines")
{
    Rig rig;
    rig.script.push_back(rig.yes("a%b\r\nc"));
    CHECK(rig.run({ "GETPIN" }) == "D a%25b%0D%0Ac\nOK\n");
    CHECK(rig.run({ "FROBNICATE" }) == "ERR 536871187 Unknown IPC command <User defined source 1>\n");
    CHECK(rig.run({ "# a comment", "" }).empty());
    CHECK(rig.run({ "getinfo flavor" }) == "D bsecret\nOK\n"); // commands are case-insensitive
    rig.out.clear();
    rig.session.tooLong();
    CHECK(rig.out == "ERR 536871183 Line too long <User defined source 1>\n");
    // Texts are cut to the Ask's bounds.
    rig.script.push_back(rig.yes("x"));
    rig.run({ "SETDESC " + std::string(kMaxAskText + 10, 'd'), "SETPROMPT " + std::string(300, 'p'), "GETPIN" });
    CHECK(rig.asked.back().description.size() == kMaxAskText);
    CHECK(rig.asked.back().prompt.size() == 255);
    CHECK(percentDecode("%41%4a%zz%4") == "AJ%zz%4");
}
