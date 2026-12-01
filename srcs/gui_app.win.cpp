#include "gui_app.hpp"

#include "activity_log.hpp"
#include "cli.hpp"
#include "erim_qr/qr.hpp"
#include "net_socket.hpp"
#include "presets.hpp"
#include "registry.hpp"
#include "resource_ids.hpp"
#include "server_launcher.hpp"

#include <commctrl.h>
#include <dwmapi.h>
#include <objidl.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <uxtheme.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

// GDI+ requires min/max in scope when NOMINMAX is defined
using std::max;
using std::min;
#include <gdiplus.h>

namespace erim::gui
{
    namespace
    {
        enum ControlId : int {
            kIdEditDir       = 101,
            kIdBtnBrowse     = 102,
            kIdEditUsersSpec = 103,
            kIdBtnClearUsers = 104,
            kIdEditAddUser   = 105,
            kIdEditAddPass   = 106,
            kIdComboAddPerm  = 107,
            kIdBtnAddRule    = 108,
            kIdComboMode     = 109,
            kIdEditPort      = 110,
            kIdBtnStart      = 111,
            kIdListServers   = 112,
            kIdBtnCopyUrl    = 113,
            kIdBtnQrCode     = 114,
            kIdBtnOpenFolder = 115,
            kIdBtnRefresh    = 116,
            kIdBtnStopOne    = 117,
            kIdBtnStopAll    = 118,
            kIdComboPresets  = 119,
            kIdBtnSavePreset = 120,
            kIdBtnDelPreset  = 121,
            kIdEditLogs      = 122,
            kIdBtnClearLogs  = 123,
            kIdBtnTray       = 124
        };

        enum TrayMenuId : UINT {
            kMenuTrayToggle  = 4001,
            kMenuTrayStopAll = 4002,
            kMenuTrayExit    = 4003
        };

        constexpr UINT kMsgTrayIcon = WM_APP + 10;

        enum class BtnStyle {
            Primary,
            Neutral,
            Danger,
            Toggle
        };

        enum class BtnIcon {
            None,
            Folder,
            Play,
            Copy,
            FolderOpen,
            Refresh,
            Stop,
            StopAll,
            Plus,
            Qr,
            Star,
            Trash,
            Tray
        };

        struct BtnMeta {
            BtnStyle style{BtnStyle::Neutral};
            BtnIcon  icon{BtnIcon::None};
            bool     hovered{false};
            bool     checked{false};
        };

        constexpr UINT_PTR kTimerRefresh = 1;

        // Modern Slate Dark Palette
        constexpr COLORREF kColBg        = RGB(15, 23, 42);    // #0F172A
        constexpr COLORREF kColCard      = RGB(22, 32, 50);    // #162032
        constexpr COLORREF kColInput     = RGB(11, 18, 32);    // #0B1220
        constexpr COLORREF kColHeaderBg  = RGB(30, 41, 59);    // #1E293B
        constexpr COLORREF kColRowA      = RGB(15, 23, 42);    // #0F172A
        constexpr COLORREF kColRowB      = RGB(20, 30, 48);    // #141E30
        constexpr COLORREF kColText      = RGB(248, 250, 252); // #F8FAFC
        constexpr COLORREF kColMuted     = RGB(148, 163, 184); // #94A3B8
        constexpr COLORREF kColCyan      = RGB(56, 189, 248);  // #38BDF8
        constexpr COLORREF kColEmerald   = RGB(52, 211, 153);  // #34D399
        constexpr COLORREF kColViolet    = RGB(167, 139, 250); // #A78BFA
        constexpr COLORREF kColAmber     = RGB(251, 191, 36);  // #FBBF24

        std::wstring utf8_to_wide(std::string_view s) {
            if (s.empty()) return {};
            int len = MultiByteToWideChar(
                CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0
            );
            std::wstring out(static_cast<size_t>(len), L'\0');
            MultiByteToWideChar(
                CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), len
            );
            return out;
        }

        std::string wide_to_utf8(std::wstring_view ws) {
            if (ws.empty()) return {};
            int len = WideCharToMultiByte(
                CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                nullptr, 0, nullptr, nullptr
            );
            std::string out(static_cast<size_t>(len), '\0');
            WideCharToMultiByte(
                CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()),
                out.data(), len, nullptr, nullptr
            );
            return out;
        }

        std::wstring get_window_text(HWND hwnd) {
            int len = GetWindowTextLengthW(hwnd);
            if (len <= 0) return {};
            std::wstring out(static_cast<size_t>(len + 1), L'\0');
            GetWindowTextW(hwnd, out.data(), len + 1);
            out.resize(static_cast<size_t>(len));
            return out;
        }

        HMENU as_menu(int id) {
            return reinterpret_cast<HMENU>(static_cast<intptr_t>(id));
        }

        void add_rounded_rect(
            Gdiplus::GraphicsPath& path,
            float x,
            float y,
            float w,
            float h,
            float r
        ) {
            float d = r * 2.0f;
            if (d > w) d = w;
            if (d > h) d = h;
            path.AddArc(x, y, d, d, 180.0f, 90.0f);
            path.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
            path.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
            path.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
            path.CloseFigure();
        }

        void draw_app_emblem(Gdiplus::Graphics& g, float x, float y, float sz) {
            float s   = sz / 256.0f;
            float rad = 54.0f * s;

            Gdiplus::GraphicsPath bg_path;
            add_rounded_rect(bg_path, x, y, sz, sz, rad);
            Gdiplus::LinearGradientBrush bg_brush(
                Gdiplus::PointF(x, y),
                Gdiplus::PointF(x + sz, y + sz),
                Gdiplus::Color(255, 15, 23, 42),
                Gdiplus::Color(255, 12, 58, 94)
            );
            g.FillPath(&bg_brush, &bg_path);

            Gdiplus::Pen border_pen(Gdiplus::Color(230, 56, 189, 248), max(1.2f, 6.0f * s));
            g.DrawPath(&border_pen, &bg_path);

            Gdiplus::LinearGradientBrush folder_brush(
                Gdiplus::PointF(x + 44.0f * s, y + 54.0f * s),
                Gdiplus::PointF(x + 212.0f * s, y + 190.0f * s),
                Gdiplus::Color(255, 34, 211, 238),
                Gdiplus::Color(255, 2, 132, 199)
            );
            Gdiplus::GraphicsPath tab_path;
            add_rounded_rect(tab_path, x + 50.0f * s, y + 56.0f * s, 74.0f * s, 34.0f * s, 10.0f * s);
            g.FillPath(&folder_brush, &tab_path);

            Gdiplus::GraphicsPath body_path;
            add_rounded_rect(body_path, x + 46.0f * s, y + 74.0f * s, 164.0f * s, 116.0f * s, 18.0f * s);
            g.FillPath(&folder_brush, &body_path);

            Gdiplus::GraphicsPath inner_path;
            add_rounded_rect(inner_path, x + 62.0f * s, y + 92.0f * s, 132.0f * s, 82.0f * s, 12.0f * s);
            Gdiplus::SolidBrush inner_brush(Gdiplus::Color(240, 11, 18, 32));
            g.FillPath(&inner_brush, &inner_path);

            float stroke = max(1.5f, 12.0f * s);
            Gdiplus::Pen up_pen(Gdiplus::Color(255, 56, 189, 248), stroke);
            up_pen.SetStartCap(Gdiplus::LineCapRound);
            up_pen.SetEndCap(Gdiplus::LineCapRound);
            g.DrawLine(&up_pen, x + 102.0f * s, y + 154.0f * s, x + 102.0f * s, y + 114.0f * s);
            g.DrawLine(&up_pen, x + 86.0f * s, y + 128.0f * s, x + 102.0f * s, y + 112.0f * s);
            g.DrawLine(&up_pen, x + 118.0f * s, y + 128.0f * s, x + 102.0f * s, y + 112.0f * s);

            Gdiplus::Pen dn_pen(Gdiplus::Color(255, 52, 211, 153), stroke);
            dn_pen.SetStartCap(Gdiplus::LineCapRound);
            dn_pen.SetEndCap(Gdiplus::LineCapRound);
            g.DrawLine(&dn_pen, x + 154.0f * s, y + 112.0f * s, x + 154.0f * s, y + 152.0f * s);
            g.DrawLine(&dn_pen, x + 138.0f * s, y + 138.0f * s, x + 154.0f * s, y + 154.0f * s);
            g.DrawLine(&dn_pen, x + 170.0f * s, y + 138.0f * s, x + 154.0f * s, y + 154.0f * s);
        }

        void draw_vector_icon(
            Gdiplus::Graphics& g,
            BtnIcon icon,
            float x,
            float y,
            float sz,
            Gdiplus::Color col
        ) {
            float stroke = max(1.3f, sz * 0.115f);
            Gdiplus::Pen pen(col, stroke);
            pen.SetStartCap(Gdiplus::LineCapRound);
            pen.SetEndCap(Gdiplus::LineCapRound);
            pen.SetLineJoin(Gdiplus::LineJoinRound);
            Gdiplus::SolidBrush brush(col);

            switch (icon) {
                case BtnIcon::None:
                    break;
                case BtnIcon::Play: {
                    Gdiplus::PointF pts[3] = {
                        {x + sz * 0.24f, y + sz * 0.16f},
                        {x + sz * 0.86f, y + sz * 0.50f},
                        {x + sz * 0.24f, y + sz * 0.84f}
                    };
                    g.FillPolygon(&brush, pts, 3);
                    break;
                }
                case BtnIcon::Folder:
                case BtnIcon::FolderOpen: {
                    Gdiplus::GraphicsPath fp;
                    add_rounded_rect(fp, x + sz * 0.08f, y + sz * 0.28f, sz * 0.84f, sz * 0.58f, sz * 0.10f);
                    g.DrawPath(&pen, &fp);
                    g.DrawLine(&pen, x + sz * 0.12f, y + sz * 0.28f, x + sz * 0.20f, y + sz * 0.16f);
                    g.DrawLine(&pen, x + sz * 0.20f, y + sz * 0.16f, x + sz * 0.44f, y + sz * 0.16f);
                    g.DrawLine(&pen, x + sz * 0.44f, y + sz * 0.16f, x + sz * 0.52f, y + sz * 0.28f);
                    if (icon == BtnIcon::FolderOpen) {
                        g.DrawLine(&pen, x + sz * 0.26f, y + sz * 0.56f, x + sz * 0.74f, y + sz * 0.56f);
                    }
                    break;
                }
                case BtnIcon::Copy: {
                    Gdiplus::GraphicsPath p1;
                    add_rounded_rect(p1, x + sz * 0.34f, y + sz * 0.30f, sz * 0.54f, sz * 0.60f, sz * 0.09f);
                    g.DrawPath(&pen, &p1);
                    g.DrawLine(&pen, x + sz * 0.24f, y + sz * 0.72f, x + sz * 0.14f, y + sz * 0.72f);
                    g.DrawLine(&pen, x + sz * 0.14f, y + sz * 0.72f, x + sz * 0.14f, y + sz * 0.12f);
                    g.DrawLine(&pen, x + sz * 0.14f, y + sz * 0.12f, x + sz * 0.66f, y + sz * 0.12f);
                    g.DrawLine(&pen, x + sz * 0.66f, y + sz * 0.12f, x + sz * 0.66f, y + sz * 0.22f);
                    break;
                }
                case BtnIcon::Refresh: {
                    g.DrawArc(&pen, x + sz * 0.14f, y + sz * 0.14f, sz * 0.72f, sz * 0.72f, -45.0f, 290.0f);
                    g.DrawLine(&pen, x + sz * 0.74f, y + sz * 0.12f, x + sz * 0.80f, y + sz * 0.34f);
                    g.DrawLine(&pen, x + sz * 0.80f, y + sz * 0.34f, x + sz * 0.58f, y + sz * 0.34f);
                    break;
                }
                case BtnIcon::Stop: {
                    Gdiplus::GraphicsPath sp;
                    add_rounded_rect(sp, x + sz * 0.20f, y + sz * 0.20f, sz * 0.60f, sz * 0.60f, sz * 0.12f);
                    g.FillPath(&brush, &sp);
                    break;
                }
                case BtnIcon::StopAll: {
                    g.DrawArc(&pen, x + sz * 0.16f, y + sz * 0.20f, sz * 0.68f, sz * 0.68f, -55.0f, 290.0f);
                    g.DrawLine(&pen, x + sz * 0.50f, y + sz * 0.10f, x + sz * 0.50f, y + sz * 0.48f);
                    break;
                }
                case BtnIcon::Plus: {
                    g.DrawLine(&pen, x + sz * 0.50f, y + sz * 0.18f, x + sz * 0.50f, y + sz * 0.82f);
                    g.DrawLine(&pen, x + sz * 0.18f, y + sz * 0.50f, x + sz * 0.82f, y + sz * 0.50f);
                    break;
                }
                case BtnIcon::Qr: {
                    g.DrawRectangle(&pen, x + sz * 0.12f, y + sz * 0.12f, sz * 0.30f, sz * 0.30f);
                    g.DrawRectangle(&pen, x + sz * 0.58f, y + sz * 0.12f, sz * 0.30f, sz * 0.30f);
                    g.DrawRectangle(&pen, x + sz * 0.12f, y + sz * 0.58f, sz * 0.30f, sz * 0.30f);
                    g.FillRectangle(&brush, x + sz * 0.58f, y + sz * 0.58f, sz * 0.14f, sz * 0.14f);
                    g.FillRectangle(&brush, x + sz * 0.74f, y + sz * 0.74f, sz * 0.14f, sz * 0.14f);
                    break;
                }
                case BtnIcon::Star: {
                    Gdiplus::PointF pts[5] = {
                        {x + sz * 0.50f, y + sz * 0.12f},
                        {x + sz * 0.82f, y + sz * 0.86f},
                        {x + sz * 0.14f, y + sz * 0.40f},
                        {x + sz * 0.86f, y + sz * 0.40f},
                        {x + sz * 0.18f, y + sz * 0.86f}
                    };
                    g.DrawPolygon(&pen, pts, 5);
                    break;
                }
                case BtnIcon::Trash: {
                    g.DrawLine(&pen, x + sz * 0.16f, y + sz * 0.24f, x + sz * 0.84f, y + sz * 0.24f);
                    g.DrawLine(&pen, x + sz * 0.36f, y + sz * 0.14f, x + sz * 0.64f, y + sz * 0.14f);
                    g.DrawRectangle(&pen, x + sz * 0.24f, y + sz * 0.24f, sz * 0.52f, sz * 0.62f);
                    break;
                }
                case BtnIcon::Tray: {
                    g.DrawLine(&pen, x + sz * 0.50f, y + sz * 0.14f, x + sz * 0.50f, y + sz * 0.64f);
                    g.DrawLine(&pen, x + sz * 0.30f, y + sz * 0.46f, x + sz * 0.50f, y + sz * 0.66f);
                    g.DrawLine(&pen, x + sz * 0.70f, y + sz * 0.46f, x + sz * 0.50f, y + sz * 0.66f);
                    g.DrawLine(&pen, x + sz * 0.16f, y + sz * 0.82f, x + sz * 0.84f, y + sz * 0.82f);
                    break;
                }
            }
        }

        HBITMAP create_protocol_badge_bmp(int size_px, int kind) {
            Gdiplus::Bitmap bmp(size_px, size_px, PixelFormat32bppARGB);
            Gdiplus::Graphics g(&bmp);
            g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
            g.Clear(Gdiplus::Color(0, 0, 0, 0));

            float s   = static_cast<float>(size_px);
            float pad = max(1.0f, s * 0.08f);
            float w   = s - 2.0f * pad;

            Gdiplus::Color bg_col =
                (kind == 0) ? Gdiplus::Color(255, 14, 116, 144)
                            : (kind == 1 ? Gdiplus::Color(255, 5, 150, 105)
                                         : Gdiplus::Color(255, 109, 40, 217));

            Gdiplus::GraphicsPath pill;
            add_rounded_rect(pill, pad, pad, w, w, s * 0.26f);
            Gdiplus::SolidBrush br(bg_col);
            g.FillPath(&br, &pill);

            Gdiplus::Pen pen(Gdiplus::Color(255, 248, 250, 252), max(1.2f, s * 0.10f));
            pen.SetStartCap(Gdiplus::LineCapRound);
            pen.SetEndCap(Gdiplus::LineCapRound);

            if (kind == 0) {
                // FTP: up/down mini arrows
                g.DrawLine(&pen, s * 0.36f, s * 0.72f, s * 0.36f, s * 0.30f);
                g.DrawLine(&pen, s * 0.24f, s * 0.42f, s * 0.36f, s * 0.28f);
                g.DrawLine(&pen, s * 0.64f, s * 0.28f, s * 0.64f, s * 0.70f);
                g.DrawLine(&pen, s * 0.76f, s * 0.58f, s * 0.64f, s * 0.72f);
            }
            else if (kind == 1) {
                // FTPS: shield / TLS lock
                Gdiplus::PointF pts[5] = {
                    {s * 0.50f, s * 0.22f},
                    {s * 0.74f, s * 0.32f},
                    {s * 0.70f, s * 0.62f},
                    {s * 0.50f, s * 0.78f},
                    {s * 0.30f, s * 0.62f}
                };
                g.DrawPolygon(&pen, pts, 5);
            }
            else {
                // SFTP: padlock
                Gdiplus::GraphicsPath lp;
                add_rounded_rect(lp, s * 0.28f, s * 0.46f, s * 0.44f, s * 0.32f, s * 0.08f);
                Gdiplus::SolidBrush wb(Gdiplus::Color(255, 248, 250, 252));
                g.FillPath(&wb, &lp);
                g.DrawArc(&pen, s * 0.34f, s * 0.22f, s * 0.32f, s * 0.34f, 180.0f, 180.0f);
            }

            HBITMAP hbm = nullptr;
            bmp.GetHBITMAP(Gdiplus::Color(0, 0, 0, 0), &hbm);
            return hbm;
        }

        bool copy_text_to_clipboard(HWND owner, const std::wstring& text) {
            if (!OpenClipboard(owner)) return false;
            EmptyClipboard();
            size_t  bytes = (text.size() + 1) * sizeof(wchar_t);
            HGLOBAL hmem  = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if (!hmem) {
                CloseClipboard();
                return false;
            }
            void* dst = GlobalLock(hmem);
            if (dst) {
                std::memcpy(dst, text.c_str(), bytes);
                GlobalUnlock(hmem);
            }
            SetClipboardData(CF_UNICODETEXT, hmem);
            CloseClipboard();
            return true;
        }

        bool browse_for_folder(HWND owner, std::wstring& path_out) {
            IFileOpenDialog* dlg = nullptr;
            HRESULT          hr  = CoCreateInstance(
                CLSID_FileOpenDialog,
                nullptr,
                CLSCTX_INPROC_SERVER,
                IID_IFileOpenDialog,
                reinterpret_cast<void**>(&dlg)
            );
            if (FAILED(hr) || !dlg) return false;

            DWORD opts = 0;
            if (SUCCEEDED(dlg->GetOptions(&opts))) {
                dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
            }
            dlg->SetTitle(L"Selecione a pasta para compartilhar");

            bool picked = false;
            if (SUCCEEDED(dlg->Show(owner))) {
                IShellItem* item = nullptr;
                if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                    PWSTR wpath = nullptr;
                    if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &wpath)) && wpath) {
                        path_out = wpath;
                        CoTaskMemFree(wpath);
                        picked = true;
                    }
                    item->Release();
                }
            }
            dlg->Release();
            return picked;
        }

        LRESULT CALLBACK lv_header_subclass(
            HWND hwnd,
            UINT msg,
            WPARAM wp,
            LPARAM lp,
            UINT_PTR,
            DWORD_PTR ref_data
        ) {
            if (msg == WM_NOTIFY) {
                auto* nm  = reinterpret_cast<NMHDR*>(lp);
                HWND  hdr = ListView_GetHeader(hwnd);
                if (hdr && nm->hwndFrom == hdr && nm->code == NM_CUSTOMDRAW) {
                    auto* hcd = reinterpret_cast<NMCUSTOMDRAW*>(lp);
                    if (hcd->dwDrawStage == CDDS_PREPAINT) {
                        return CDRF_NOTIFYITEMDRAW;
                    }
                    if (hcd->dwDrawStage == CDDS_ITEMPREPAINT) {
                        HBRUSH hbr = CreateSolidBrush(kColHeaderBg);
                        FillRect(hcd->hdc, &hcd->rc, hbr);
                        DeleteObject(hbr);

                        HPEN    div_pen = CreatePen(PS_SOLID, 1, RGB(51, 65, 85));
                        HGDIOBJ old_pen = SelectObject(hcd->hdc, div_pen);
                        MoveToEx(hcd->hdc, hcd->rc.left, hcd->rc.bottom - 1, nullptr);
                        LineTo(hcd->hdc, hcd->rc.right, hcd->rc.bottom - 1);
                        MoveToEx(hcd->hdc, hcd->rc.right - 1, hcd->rc.top + 4, nullptr);
                        LineTo(hcd->hdc, hcd->rc.right - 1, hcd->rc.bottom - 4);
                        SelectObject(hcd->hdc, old_pen);
                        DeleteObject(div_pen);

                        wchar_t col_text[128]{};
                        HDITEMW hdi{};
                        hdi.mask       = HDI_TEXT;
                        hdi.pszText    = col_text;
                        hdi.cchTextMax = 128;
                        Header_GetItem(hdr, static_cast<int>(hcd->dwItemSpec), &hdi);

                        HFONT   font     = reinterpret_cast<HFONT>(ref_data);
                        HGDIOBJ old_font = font ? SelectObject(hcd->hdc, font) : nullptr;
                        SetBkMode(hcd->hdc, TRANSPARENT);
                        SetTextColor(hcd->hdc, RGB(203, 213, 225));
                        RECT tr = hcd->rc;
                        tr.left += 8;
                        tr.right -= 4;
                        DrawTextW(
                            hcd->hdc, col_text, -1, &tr,
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS
                        );
                        if (old_font) SelectObject(hcd->hdc, old_font);
                        return CDRF_SKIPDEFAULT;
                    }
                }
            }
            return DefSubclassProc(hwnd, msg, wp, lp);
        }

        LRESULT CALLBACK hover_btn_subclass(
            HWND hwnd,
            UINT msg,
            WPARAM wp,
            LPARAM lp,
            UINT_PTR,
            DWORD_PTR ref_data
        ) {
            auto* meta = reinterpret_cast<BtnMeta*>(ref_data);
            if (meta) {
                if (msg == WM_MOUSEMOVE) {
                    if (!meta->hovered) {
                        meta->hovered = true;
                        TRACKMOUSEEVENT tme{};
                        tme.cbSize    = sizeof(tme);
                        tme.dwFlags   = TME_LEAVE;
                        tme.hwndTrack = hwnd;
                        TrackMouseEvent(&tme);
                        InvalidateRect(hwnd, nullptr, FALSE);
                    }
                }
                else if (msg == WM_MOUSELEAVE) {
                    meta->hovered = false;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
                else if (msg == WM_SETCURSOR) {
                    SetCursor(LoadCursorW(nullptr, IDC_HAND));
                    return TRUE;
                }
                else if (msg == WM_NCDESTROY) {
                    delete meta;
                    SetWindowSubclass(hwnd, hover_btn_subclass, 1, 0);
                }
            }
            return DefSubclassProc(hwnd, msg, wp, lp);
        }

        struct QrPopupData {
            erim::qr::QrCode qr;
            std::wstring     url;
            std::wstring     subtitle;
        };

        LRESULT CALLBACK qr_popup_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
            auto* data = reinterpret_cast<QrPopupData*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
            switch (msg) {
                case WM_CREATE: {
                    auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
                    SetWindowLongPtrW(
                        hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams)
                    );
                    BOOL     dark = TRUE;
                    COLORREF cap  = kColBg;
                    DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark));
                    DwmSetWindowAttribute(hwnd, 35, &cap, sizeof(cap));
                    return 0;
                }
                case WM_KEYDOWN:
                    if (wp == VK_ESCAPE) {
                        DestroyWindow(hwnd);
                        return 0;
                    }
                    break;
                case WM_PAINT: {
                    PAINTSTRUCT ps{};
                    HDC         hdc = BeginPaint(hwnd, &ps);
                    RECT        rc{};
                    GetClientRect(hwnd, &rc);
                    int cw = rc.right - rc.left;
                    int ch = rc.bottom - rc.top;

                    Gdiplus::Graphics g(hdc);
                    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
                    g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

                    Gdiplus::SolidBrush bg(Gdiplus::Color(255, 15, 23, 42));
                    g.FillRectangle(&bg, 0, 0, cw, ch);

                    if (data && data->qr.size > 0) {
                        int   pad       = 22;
                        int   card_size = min(cw - 2 * pad, ch - 110);
                        int   card_x    = (cw - card_size) / 2;
                        int   card_y    = 18;
                        Gdiplus::GraphicsPath wp_path;
                        add_rounded_rect(
                            wp_path, static_cast<float>(card_x), static_cast<float>(card_y),
                            static_cast<float>(card_size), static_cast<float>(card_size), 14.0f
                        );
                        Gdiplus::SolidBrush wb(Gdiplus::Color(255, 255, 255, 255));
                        g.FillPath(&wb, &wp_path);

                        int quiet  = 4;
                        int total  = data->qr.size + quiet * 2;
                        int cell   = max(2, (card_size - 20) / total);
                        int qr_px  = cell * data->qr.size;
                        int ox     = card_x + (card_size - qr_px) / 2;
                        int oy     = card_y + (card_size - qr_px) / 2;

                        Gdiplus::SolidBrush dark_br(Gdiplus::Color(255, 15, 23, 42));
                        g.SetSmoothingMode(Gdiplus::SmoothingModeNone);
                        for (int y = 0; y < data->qr.size; ++y) {
                            for (int x = 0; x < data->qr.size; ++x) {
                                if (data->qr.at(x, y)) {
                                    g.FillRectangle(&dark_br, ox + x * cell, oy + y * cell, cell, cell);
                                }
                            }
                        }
                        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);

                        Gdiplus::FontFamily ff(L"Segoe UI");
                        Gdiplus::Font f_url(&ff, 10.5f, Gdiplus::FontStyleBold, Gdiplus::UnitPoint);
                        Gdiplus::Font f_sub(&ff, 8.5f, Gdiplus::FontStyleRegular, Gdiplus::UnitPoint);
                        Gdiplus::StringFormat sf;
                        sf.SetAlignment(Gdiplus::StringAlignmentCenter);

                        Gdiplus::SolidBrush cyan_br(Gdiplus::Color(255, 56, 189, 248));
                        Gdiplus::SolidBrush muted_br(Gdiplus::Color(255, 148, 163, 184));
                        Gdiplus::RectF r1(
                            12.0f, static_cast<float>(card_y + card_size + 14),
                            static_cast<float>(cw - 24), 26.0f
                        );
                        Gdiplus::RectF r2(
                            12.0f, static_cast<float>(card_y + card_size + 42),
                            static_cast<float>(cw - 24), 24.0f
                        );
                        g.DrawString(data->url.c_str(), -1, &f_url, r1, &sf, &cyan_br);
                        g.DrawString(data->subtitle.c_str(), -1, &f_sub, r2, &sf, &muted_br);
                    }
                    EndPaint(hwnd, &ps);
                    return 0;
                }
                case WM_DESTROY:
                    delete data;
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    return 0;
                default:
                    break;
            }
            return DefWindowProcW(hwnd, msg, wp, lp);
        }

        void show_qr_popup(HWND owner, const std::string& url, const std::wstring& subtitle) {
            static bool registered = false;
            HINSTANCE   hinst      = GetModuleHandleW(nullptr);
            const wchar_t* kCls    = L"ErimFtpQrPopupClass";
            if (!registered) {
                WNDCLASSEXW wc{};
                wc.cbSize        = sizeof(wc);
                wc.lpfnWndProc   = qr_popup_proc;
                wc.hInstance     = hinst;
                wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
                wc.lpszClassName = kCls;
                wc.hIcon         = static_cast<HICON>(LoadImageW(
                    hinst, MAKEINTRESOURCEW(IDI_ERIM_APP_ICON), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR
                ));
                if (RegisterClassExW(&wc)) registered = true;
            }

            auto* data     = new QrPopupData{};
            data->qr       = erim::qr::encode_text(url);
            data->url      = utf8_to_wide(url);
            data->subtitle = subtitle;

            UINT dpi = GetDpiForWindow(owner);
            int  w   = MulDiv(360, static_cast<int>(dpi), 96);
            int  h   = MulDiv(435, static_cast<int>(dpi), 96);
            RECT orc{};
            GetWindowRect(owner, &orc);
            int px = orc.left + ((orc.right - orc.left) - w) / 2;
            int py = orc.top + ((orc.bottom - orc.top) - h) / 2;

            HWND pop = CreateWindowExW(
                WS_EX_DLGMODALFRAME,
                kCls,
                L"QR Code — Conectar via Celular",
                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                px, py, w, h,
                owner, nullptr, hinst, data
            );
            if (!pop) {
                delete data;
            }
        }

        struct AppState {
            HWND hwnd{nullptr};
            UINT dpi{96};

            HFONT      font_ui{nullptr};
            HFONT      font_bold{nullptr};
            HFONT      font_mono{nullptr};
            HBRUSH     br_bg{nullptr};
            HBRUSH     br_card{nullptr};
            HBRUSH     br_input{nullptr};
            HIMAGELIST img_list{nullptr};
            HICON      tray_icon{nullptr};
            bool       tray_added{false};

            HWND btn_tray{nullptr};

            HWND lbl_dir{nullptr};
            HWND edit_dir{nullptr};
            HWND btn_browse{nullptr};

            HWND lbl_users_spec{nullptr};
            HWND edit_users_spec{nullptr};
            HWND btn_clear_users{nullptr};

            HWND lbl_add_user{nullptr};
            HWND edit_add_user{nullptr};
            HWND lbl_add_pass{nullptr};
            HWND edit_add_pass{nullptr};
            HWND lbl_add_perm{nullptr};
            HWND combo_add_perm{nullptr};
            HWND btn_add_rule{nullptr};

            HWND lbl_mode{nullptr};
            HWND combo_mode{nullptr};
            HWND lbl_port{nullptr};
            HWND edit_port{nullptr};
            HWND lbl_presets{nullptr};
            HWND combo_presets{nullptr};
            HWND btn_save_preset{nullptr};
            HWND btn_del_preset{nullptr};
            HWND btn_start{nullptr};

            HWND list_servers{nullptr};
            HWND btn_copy_url{nullptr};
            HWND btn_qr_code{nullptr};
            HWND btn_open_folder{nullptr};
            HWND btn_refresh{nullptr};
            HWND btn_stop_one{nullptr};
            HWND btn_stop_all{nullptr};

            HWND edit_logs{nullptr};
            HWND btn_clear_logs{nullptr};

            // Cached card & input frame rects for clean GDI+ painting
            RECT              rc_card1{};
            RECT              rc_card2{};
            RECT              rc_card3{};
            RECT              rc_status{};
            std::vector<RECT> input_frames;

            std::string                             lan_ip{"127.0.0.1"};
            std::wstring                            status_msg{L"Pronto. Configure acima e clique em Iniciar Servidor."};
            bool                                    status_is_error{false};
            std::vector<erim::reg::ServerRecord>    records;
            std::vector<erim::presets::ServerPreset> presets;
            std::string                             last_log_snapshot;

            int sc(int px) const noexcept {
                return MulDiv(px, static_cast<int>(dpi), 96);
            }

            BtnMeta* get_btn_meta(HWND h) const {
                DWORD_PTR data = 0;
                if (GetWindowSubclass(h, hover_btn_subclass, 1, &data)) {
                    return reinterpret_cast<BtnMeta*>(data);
                }
                return nullptr;
            }

            void set_status(const std::wstring& msg, bool is_err = false) {
                status_msg      = msg;
                status_is_error = is_err;
                InvalidateRect(hwnd, &rc_status, FALSE);
            }

            void create_resources() {
                auto make_font = [&](int pt, int weight) -> HFONT {
                    int height = -MulDiv(pt, static_cast<int>(dpi), 72);
                    return CreateFontW(
                        height, 0, 0, 0, weight, FALSE, FALSE, FALSE,
                        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
                    );
                };
                font_ui   = make_font(9, FW_NORMAL);
                font_bold = make_font(9, FW_SEMIBOLD);
                font_mono = CreateFontW(
                    -MulDiv(9, static_cast<int>(dpi), 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                    DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                    CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas"
                );

                br_bg    = CreateSolidBrush(kColBg);
                br_card  = CreateSolidBrush(kColCard);
                br_input = CreateSolidBrush(kColInput);

                int ico_sz = sc(16);
                img_list   = ImageList_Create(ico_sz, ico_sz, ILC_COLOR32 | ILC_MASK, 3, 1);
                for (int k = 0; k < 3; ++k) {
                    HBITMAP hbm = create_protocol_badge_bmp(ico_sz, k);
                    if (hbm) {
                        ImageList_Add(img_list, hbm, nullptr);
                        DeleteObject(hbm);
                    }
                }
            }

            void destroy_resources() {
                remove_tray_icon();
                if (tray_icon) DestroyIcon(tray_icon);
                if (font_ui) DeleteObject(font_ui);
                if (font_bold) DeleteObject(font_bold);
                if (font_mono) DeleteObject(font_mono);
                if (br_bg) DeleteObject(br_bg);
                if (br_card) DeleteObject(br_card);
                if (br_input) DeleteObject(br_input);
                if (img_list) ImageList_Destroy(img_list);
                tray_icon = nullptr;
                font_ui = font_bold = font_mono = nullptr;
                br_bg = br_card = br_input = nullptr;
                img_list                   = nullptr;
            }

            void add_tray_icon(HINSTANCE hinst) {
                tray_icon = static_cast<HICON>(LoadImageW(
                    hinst, MAKEINTRESOURCEW(IDI_ERIM_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR
                ));
                NOTIFYICONDATAW nid{};
                nid.cbSize           = sizeof(nid);
                nid.hWnd             = hwnd;
                nid.uID              = 1;
                nid.uFlags           = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                nid.uCallbackMessage = kMsgTrayIcon;
                nid.hIcon            = tray_icon ? tray_icon : LoadIconW(nullptr, IDI_APPLICATION);
                wcscpy_s(nid.szTip, L"erim-ftp-gui");
                if (Shell_NotifyIconW(NIM_ADD, &nid)) {
                    tray_added = true;
                }
            }

            void update_tray_tooltip() {
                if (!tray_added) return;
                NOTIFYICONDATAW nid{};
                nid.cbSize = sizeof(nid);
                nid.hWnd   = hwnd;
                nid.uID    = 1;
                nid.uFlags = NIF_TIP;
                std::wstring tip = L"erim-ftp-gui — " + std::to_wstring(records.size())
                                 + L" servidor(es) ativo(s)";
                wcsncpy_s(nid.szTip, tip.c_str(), _TRUNCATE);
                Shell_NotifyIconW(NIM_MODIFY, &nid);
            }

            void remove_tray_icon() {
                if (!tray_added) return;
                NOTIFYICONDATAW nid{};
                nid.cbSize = sizeof(nid);
                nid.hWnd   = hwnd;
                nid.uID    = 1;
                Shell_NotifyIconW(NIM_DELETE, &nid);
                tray_added = false;
            }

            HWND add_custom_btn(
                HINSTANCE hinst,
                const wchar_t* text,
                int id,
                BtnStyle style,
                BtnIcon icon,
                bool initial_checked = false
            ) {
                HWND h = CreateWindowExW(
                    0, L"BUTTON", text,
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                    0, 0, 10, 10, hwnd, as_menu(id), hinst, nullptr
                );
                if (h) {
                    auto* meta    = new BtnMeta{style, icon, false, initial_checked};
                    SetWindowSubclass(h, hover_btn_subclass, 1, reinterpret_cast<DWORD_PTR>(meta));
                }
                return h;
            }

            void init_controls(HINSTANCE hinst) {
                create_resources();

                auto add = [&](const wchar_t* cls, const wchar_t* txt, DWORD style,
                               DWORD ex_style, int id, HFONT font) -> HWND {
                    HWND h = CreateWindowExW(
                        ex_style, cls, txt, style | WS_CHILD | WS_VISIBLE,
                        0, 0, 10, 10, hwnd, as_menu(id), hinst, nullptr
                    );
                    if (h && font) {
                        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
                    }
                    return h;
                };

                btn_tray = add_custom_btn(
                    hinst, L"Bandeja", kIdBtnTray, BtnStyle::Neutral, BtnIcon::Tray
                );

                lbl_dir = add(L"STATIC", L"Pasta", SS_LEFT | SS_CENTERIMAGE, 0, 0, font_bold);
                std::wstring    default_dir = L"D:\\Downloads";
                std::error_code ec;
                if (!std::filesystem::exists(default_dir, ec)) {
                    default_dir = std::filesystem::current_path(ec).wstring();
                }
                edit_dir = add(
                    L"EDIT", default_dir.c_str(),
                    ES_AUTOHSCROLL | WS_TABSTOP, 0, kIdEditDir, font_ui
                );
                btn_browse = add_custom_btn(
                    hinst, L"Procurar", kIdBtnBrowse, BtnStyle::Neutral, BtnIcon::Folder
                );

                lbl_users_spec = add(L"STATIC", L"Contas", SS_LEFT | SS_CENTERIMAGE, 0, 0, font_bold);
                edit_users_spec = add(
                    L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, 0, kIdEditUsersSpec, font_ui
                );
                SendMessageW(
                    edit_users_spec, EM_SETCUEBANNER, FALSE,
                    reinterpret_cast<LPARAM>(L"vazio = ::r (anonimo)  |  ex: erim:1234:rw,gustavo,*:code:r")
                );
                btn_clear_users = add_custom_btn(
                    hinst, L"Limpar", kIdBtnClearUsers, BtnStyle::Neutral, BtnIcon::Refresh
                );

                lbl_add_user = add(L"STATIC", L"Usuario", SS_LEFT | SS_CENTERIMAGE, 0, 0, font_bold);
                edit_add_user = add(
                    L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, 0, kIdEditAddUser, font_ui
                );
                SendMessageW(
                    edit_add_user, EM_SETCUEBANNER, FALSE,
                    reinterpret_cast<LPARAM>(L"nome, * ou vazio")
                );

                lbl_add_pass = add(L"STATIC", L"Senha", SS_LEFT | SS_CENTERIMAGE, 0, 0, font_bold);
                edit_add_pass = add(
                    L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, 0, kIdEditAddPass, font_ui
                );
                SendMessageW(
                    edit_add_pass, EM_SETCUEBANNER, FALSE,
                    reinterpret_cast<LPARAM>(L"opcional")
                );

                lbl_add_perm = add(L"STATIC", L"Perm", SS_LEFT | SS_CENTERIMAGE, 0, 0, font_bold);
                combo_add_perm = add(
                    L"COMBOBOX", L"",
                    CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0, kIdComboAddPerm, font_ui
                );
                SetWindowTheme(combo_add_perm, L"DarkMode_CFD", nullptr);
                SendMessageW(combo_add_perm, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"r"));
                SendMessageW(combo_add_perm, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"rw"));
                SendMessageW(combo_add_perm, CB_SETCURSEL, 0, 0);

                btn_add_rule = add_custom_btn(
                    hinst, L"Adicionar", kIdBtnAddRule, BtnStyle::Neutral, BtnIcon::Plus
                );

                lbl_mode = add(L"STATIC", L"Modo", SS_LEFT | SS_CENTERIMAGE, 0, 0, font_bold);
                combo_mode = add(
                    L"COMBOBOX", L"",
                    CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0, kIdComboMode, font_ui
                );
                SetWindowTheme(combo_mode, L"DarkMode_CFD", nullptr);
                SendMessageW(combo_mode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"ftp"));
                SendMessageW(combo_mode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"ftps"));
                SendMessageW(combo_mode, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"sftp"));
                SendMessageW(combo_mode, CB_SETCURSEL, 0, 0);

                lbl_port = add(L"STATIC", L"Porta", SS_LEFT | SS_CENTERIMAGE, 0, 0, font_bold);
                edit_port = add(
                    L"EDIT", L"2121",
                    ES_NUMBER | ES_AUTOHSCROLL | WS_TABSTOP, 0, kIdEditPort, font_ui
                );

                lbl_presets = add(L"STATIC", L"Favoritos", SS_LEFT | SS_CENTERIMAGE, 0, 0, font_bold);
                combo_presets = add(
                    L"COMBOBOX", L"",
                    CBS_DROPDOWNLIST | WS_TABSTOP | WS_VSCROLL, 0, kIdComboPresets, font_ui
                );
                SetWindowTheme(combo_presets, L"DarkMode_CFD", nullptr);
                btn_save_preset = add_custom_btn(
                    hinst, L"Salvar", kIdBtnSavePreset, BtnStyle::Neutral, BtnIcon::Star
                );
                btn_del_preset = add_custom_btn(
                    hinst, L"", kIdBtnDelPreset, BtnStyle::Danger, BtnIcon::Trash
                );

                btn_start = add_custom_btn(
                    hinst, L"Iniciar Servidor", kIdBtnStart, BtnStyle::Primary, BtnIcon::Play
                );

                list_servers = add(
                    WC_LISTVIEWW, L"",
                    LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_TABSTOP,
                    0, kIdListServers, font_ui
                );
                ListView_SetExtendedListViewStyle(
                    list_servers, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER
                );
                ListView_SetBkColor(list_servers, kColRowA);
                ListView_SetTextBkColor(list_servers, kColRowA);
                ListView_SetTextColor(list_servers, kColText);
                ListView_SetImageList(list_servers, img_list, LVSIL_SMALL);
                SetWindowTheme(list_servers, L"DarkMode_Explorer", nullptr);

                HWND hdr = ListView_GetHeader(list_servers);
                if (hdr) {
                    SetWindowTheme(hdr, L"DarkMode_ItemsView", nullptr);
                }
                SetWindowSubclass(
                    list_servers, lv_header_subclass, 2, reinterpret_cast<DWORD_PTR>(font_bold)
                );

                struct ColDef {
                    const wchar_t* title;
                    int            width;
                };
                const ColDef cols[] = {
                    {L"Modo", 78},
                    {L"Porta", 60},
                    {L"PID", 66},
                    {L"Contas / Permissoes", 185},
                    {L"Endereco LAN", 200},
                    {L"Pasta Compartilhada", 230}
                };
                for (int i = 0; i < 6; ++i) {
                    LVCOLUMNW col{};
                    col.mask     = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
                    col.pszText  = const_cast<LPWSTR>(cols[i].title);
                    col.cx       = sc(cols[i].width);
                    col.iSubItem = i;
                    ListView_InsertColumn(list_servers, i, &col);
                }

                btn_copy_url = add_custom_btn(
                    hinst, L"Copiar URL", kIdBtnCopyUrl, BtnStyle::Neutral, BtnIcon::Copy
                );
                btn_qr_code = add_custom_btn(
                    hinst, L"QR Code", kIdBtnQrCode, BtnStyle::Neutral, BtnIcon::Qr
                );
                btn_open_folder = add_custom_btn(
                    hinst, L"Abrir Pasta", kIdBtnOpenFolder, BtnStyle::Neutral, BtnIcon::FolderOpen
                );
                btn_refresh = add_custom_btn(
                    hinst, L"Atualizar", kIdBtnRefresh, BtnStyle::Neutral, BtnIcon::Refresh
                );
                btn_stop_one = add_custom_btn(
                    hinst, L"Parar Selecionado", kIdBtnStopOne, BtnStyle::Danger, BtnIcon::Stop
                );
                btn_stop_all = add_custom_btn(
                    hinst, L"Parar Todos", kIdBtnStopAll, BtnStyle::Danger, BtnIcon::StopAll
                );

                edit_logs = add(
                    L"EDIT", L"",
                    ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                    0, kIdEditLogs, font_mono
                );
                SetWindowTheme(edit_logs, L"DarkMode_Explorer", nullptr);
                btn_clear_logs = add_custom_btn(
                    hinst, L"Limpar Logs", kIdBtnClearLogs, BtnStyle::Neutral, BtnIcon::Trash
                );

                add_tray_icon(hinst);
                reload_presets_combo();
            }

            void place_edit_with_frame(HWND edit, int x, int y, int w, int h) {
                input_frames.push_back(RECT{x, y, x + w, y + h});
                int pad_x = sc(8);
                int pad_y = sc(5);
                MoveWindow(edit, x + pad_x, y + pad_y, max(10, w - 2 * pad_x), max(14, h - 2 * pad_y), TRUE);
            }

            void layout(int client_w, int client_h) {
                if (client_w <= 0 || client_h <= 0) return;

                input_frames.clear();

                const int m     = sc(18);
                const int pad   = sc(16);
                const int row_h = sc(30);
                const int gap   = sc(12);
                const int sb_h  = sc(30);

                rc_status = RECT{0, client_h - sb_h, client_w, client_h};

                // Header tray button (rightmost)
                int tray_w = sc(96);
                MoveWindow(btn_tray, client_w - m - tray_w, sc(22), tray_w, sc(28), TRUE);

                // Card 1: Novo Servidor (4 rows: Pasta, Contas, Quick-Add, Modo/Porta/Favoritos/Start)
                int g1_y = sc(74);
                int g1_h = sc(206);
                int g_w  = client_w - 2 * m;
                rc_card1 = RECT{m, g1_y, m + g_w, g1_y + g1_h};

                int x0    = m + pad;
                int x_end = m + g_w - pad;
                int lw    = sc(62);
                int bw    = sc(112);

                // Row 1: Pasta
                int r1_y = g1_y + sc(40);
                MoveWindow(lbl_dir, x0, r1_y, lw, row_h, TRUE);
                place_edit_with_frame(
                    edit_dir, x0 + lw + sc(6), r1_y, x_end - (x0 + lw + sc(6)) - bw - sc(10), row_h
                );
                MoveWindow(btn_browse, x_end - bw, r1_y, bw, row_h, TRUE);

                // Row 2: Contas (--user= spec)
                int r2_y = r1_y + row_h + gap;
                MoveWindow(lbl_users_spec, x0, r2_y, lw, row_h, TRUE);
                place_edit_with_frame(
                    edit_users_spec, x0 + lw + sc(6), r2_y,
                    x_end - (x0 + lw + sc(6)) - bw - sc(10), row_h
                );
                MoveWindow(btn_clear_users, x_end - bw, r2_y, bw, row_h, TRUE);

                // Row 3: Quick-Add rule (Usuario + Senha + Perm + Adicionar)
                int r3_y   = r2_y + row_h + gap;
                int pass_l = sc(48);
                int perm_l = sc(40);
                int perm_w = sc(64);
                int avail3 = x_end - x0 - lw - sc(6) - sc(14) - pass_l - sc(6) - sc(14)
                           - perm_l - sc(6) - perm_w - sc(10) - bw;
                int field_w = max(sc(90), avail3 / 2);
                int cx      = x0;
                MoveWindow(lbl_add_user, cx, r3_y, lw, row_h, TRUE);
                cx += lw + sc(6);
                place_edit_with_frame(edit_add_user, cx, r3_y, field_w, row_h);
                cx += field_w + sc(14);
                MoveWindow(lbl_add_pass, cx, r3_y, pass_l, row_h, TRUE);
                cx += pass_l + sc(6);
                place_edit_with_frame(edit_add_pass, cx, r3_y, field_w, row_h);
                cx += field_w + sc(14);
                MoveWindow(lbl_add_perm, cx, r3_y, perm_l, row_h, TRUE);
                cx += perm_l + sc(6);
                MoveWindow(combo_add_perm, cx, r3_y + sc(2), perm_w, sc(120), TRUE);
                MoveWindow(btn_add_rule, x_end - bw, r3_y, bw, row_h, TRUE);

                // Row 4: Modo + Porta + Favoritos + Salvar/Del + Iniciar Servidor
                int r4_y    = r3_y + row_h + gap;
                int start_w = sc(160);
                cx          = x0;
                MoveWindow(lbl_mode, cx, r4_y, lw, row_h, TRUE);
                cx += lw + sc(6);
                MoveWindow(combo_mode, cx, r4_y + sc(2), sc(78), sc(140), TRUE);
                cx += sc(78) + sc(14);
                MoveWindow(lbl_port, cx, r4_y, sc(42), row_h, TRUE);
                cx += sc(42) + sc(4);
                place_edit_with_frame(edit_port, cx, r4_y, sc(70), row_h);
                cx += sc(70) + sc(14);

                int save_w = sc(78);
                int del_w  = sc(32);
                int fav_l  = sc(64);
                MoveWindow(lbl_presets, cx, r4_y, fav_l, row_h, TRUE);
                cx += fav_l + sc(4);
                int fav_w = max(sc(96), x_end - start_w - sc(12) - del_w - sc(6) - save_w - sc(6) - cx);
                MoveWindow(combo_presets, cx, r4_y + sc(2), fav_w, sc(160), TRUE);
                cx += fav_w + sc(6);
                MoveWindow(btn_save_preset, cx, r4_y, save_w, row_h, TRUE);
                cx += save_w + sc(6);
                MoveWindow(btn_del_preset, cx, r4_y, del_w, row_h, TRUE);

                MoveWindow(btn_start, x_end - start_w, r4_y - sc(1), start_w, row_h + sc(2), TRUE);

                // Card 2 (Servidores Ativos) & Card 3 (Logs em Tempo Real)
                int g2_y      = g1_y + g1_h + sc(14);
                int rem_h     = max(sc(290), client_h - sb_h - g2_y - sc(14));
                int g3_h      = clamp_log_h(rem_h);
                int g2_h      = max(sc(165), rem_h - g3_h - sc(12));
                rc_card2      = RECT{m, g2_y, m + g_w, g2_y + g2_h};

                int btn_h = sc(32);
                int lv_y  = g2_y + sc(40);
                int lv_h  = max(sc(76), g2_h - sc(40) - btn_h - sc(22));
                MoveWindow(list_servers, x0, lv_y, x_end - x0, lv_h, TRUE);

                // Action buttons row
                int act_y = lv_y + lv_h + sc(10);
                int bx    = x0;
                MoveWindow(btn_copy_url, bx, act_y, sc(104), btn_h, TRUE);
                bx += sc(104) + sc(8);
                MoveWindow(btn_qr_code, bx, act_y, sc(96), btn_h, TRUE);
                bx += sc(96) + sc(8);
                MoveWindow(btn_open_folder, bx, act_y, sc(104), btn_h, TRUE);
                bx += sc(104) + sc(8);
                MoveWindow(btn_refresh, bx, act_y, sc(96), btn_h, TRUE);

                int stop_all_w = sc(112);
                int stop_one_w = sc(146);
                MoveWindow(btn_stop_all, x_end - stop_all_w, act_y, stop_all_w, btn_h, TRUE);
                MoveWindow(
                    btn_stop_one, x_end - stop_all_w - sc(8) - stop_one_w,
                    act_y, stop_one_w, btn_h, TRUE
                );

                // Card 3: Logs em Tempo Real
                int g3_y = g2_y + g2_h + sc(12);
                rc_card3 = RECT{m, g3_y, m + g_w, g3_y + g3_h};
                int clr_w = sc(110);
                MoveWindow(btn_clear_logs, x_end - clr_w, g3_y + sc(8), clr_w, sc(24), TRUE);
                int log_y = g3_y + sc(38);
                int log_h = max(sc(48), g3_h - sc(48));
                MoveWindow(edit_logs, x0, log_y, x_end - x0, log_h, TRUE);

                InvalidateRect(hwnd, nullptr, TRUE);
            }

            int clamp_log_h(int rem_h) const noexcept {
                int desired = rem_h * 34 / 100;
                return max(sc(110), min(sc(180), desired));
            }

            void paint_window(HDC hdc) {
                RECT rc{};
                GetClientRect(hwnd, &rc);
                int cw = rc.right - rc.left;
                int ch = rc.bottom - rc.top;
                if (cw <= 0 || ch <= 0) return;

                // Double-buffered paint to prevent flicker
                HDC     mem_dc = CreateCompatibleDC(hdc);
                HBITMAP mem_bm = CreateCompatibleBitmap(hdc, cw, ch);
                HGDIOBJ old_bm = SelectObject(mem_dc, mem_bm);

                Gdiplus::Graphics g(mem_dc);
                g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
                g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

                // Background
                Gdiplus::SolidBrush bg_br(Gdiplus::Color(255, 15, 23, 42));
                g.FillRectangle(&bg_br, 0, 0, cw, ch);

                const float m = static_cast<float>(sc(18));

                // Header emblem + title
                float ico_sz = static_cast<float>(sc(42));
                draw_app_emblem(g, m, static_cast<float>(sc(16)), ico_sz);

                Gdiplus::FontFamily ff(L"Segoe UI");
                Gdiplus::Font       f_title(&ff, 15.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPoint);
                Gdiplus::Font       f_sub(&ff, 8.8f, Gdiplus::FontStyleRegular, Gdiplus::UnitPoint);
                Gdiplus::Font       f_sec(&ff, 10.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPoint);
                Gdiplus::Font       f_pill(&ff, 8.6f, Gdiplus::FontStyleBold, Gdiplus::UnitPoint);

                Gdiplus::SolidBrush br_white(Gdiplus::Color(255, 248, 250, 252));
                Gdiplus::SolidBrush br_muted(Gdiplus::Color(255, 148, 163, 184));
                Gdiplus::SolidBrush br_cyan(Gdiplus::Color(255, 56, 189, 248));
                Gdiplus::SolidBrush br_emerald(Gdiplus::Color(255, 52, 211, 153));
                Gdiplus::SolidBrush br_red(Gdiplus::Color(255, 248, 113, 113));

                float tx = m + ico_sz + static_cast<float>(sc(12));
                g.DrawString(L"erim-ftp", -1, &f_title, Gdiplus::PointF(tx, static_cast<float>(sc(14))), &br_white);
                g.DrawString(
                    L"Servidor Nativo C++23  ·  FTP / FTPS / SFTP",
                    -1, &f_sub, Gdiplus::PointF(tx, static_cast<float>(sc(40))), &br_muted
                );

                // Right header pills: LAN IP + Active Count
                auto draw_pill = [&](float rx, float py, float pw, float ph,
                                     Gdiplus::Color dot_col, const std::wstring& label) {
                    Gdiplus::GraphicsPath pp;
                    add_rounded_rect(pp, rx, py, pw, ph, ph * 0.5f);
                    Gdiplus::SolidBrush pbg(Gdiplus::Color(255, 22, 32, 50));
                    Gdiplus::Pen        pbd(Gdiplus::Color(255, 39, 52, 73), 1.0f);
                    g.FillPath(&pbg, &pp);
                    g.DrawPath(&pbd, &pp);

                    float dr = static_cast<float>(sc(4));
                    Gdiplus::SolidBrush dbr(dot_col);
                    g.FillEllipse(&dbr, rx + static_cast<float>(sc(11)), py + ph * 0.5f - dr, dr * 2.0f, dr * 2.0f);

                    Gdiplus::StringFormat sf;
                    sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                    Gdiplus::RectF tr(
                        rx + static_cast<float>(sc(24)), py,
                        pw - static_cast<float>(sc(30)), ph
                    );
                    g.DrawString(label.c_str(), -1, &f_pill, tr, &sf, &br_white);
                };

                float pill_h  = static_cast<float>(sc(28));
                float pill_y  = static_cast<float>(sc(22));
                float tray_w  = static_cast<float>(sc(96));
                float lan_w   = static_cast<float>(sc(168));
                float act_w   = static_cast<float>(sc(112));
                float lan_x   = static_cast<float>(cw) - m - tray_w - static_cast<float>(sc(10)) - lan_w;
                float act_x   = lan_x - static_cast<float>(sc(10)) - act_w;

                std::wstring lan_txt = L"LAN  " + utf8_to_wide(lan_ip);
                draw_pill(lan_x, pill_y, lan_w, pill_h, Gdiplus::Color(255, 56, 189, 248), lan_txt);

                bool         any_active = !records.empty();
                std::wstring act_txt =
                    any_active ? (std::to_wstring(records.size()) + L" ativo(s)") : L"Inativo";
                draw_pill(
                    act_x, pill_y, act_w, pill_h,
                    any_active ? Gdiplus::Color(255, 52, 211, 153) : Gdiplus::Color(255, 100, 116, 139),
                    act_txt
                );

                // Cards
                auto draw_card = [&](const RECT& r, const wchar_t* title, const wchar_t* tag,
                                     Gdiplus::Color accent) {
                    Gdiplus::GraphicsPath cp;
                    add_rounded_rect(
                        cp,
                        static_cast<float>(r.left),
                        static_cast<float>(r.top),
                        static_cast<float>(r.right - r.left),
                        static_cast<float>(r.bottom - r.top),
                        static_cast<float>(sc(12))
                    );
                    Gdiplus::SolidBrush cbg(Gdiplus::Color(255, 22, 32, 50));
                    Gdiplus::Pen        cbd(Gdiplus::Color(255, 39, 52, 73), 1.0f);
                    g.FillPath(&cbg, &cp);
                    g.DrawPath(&cbd, &cp);

                    // Accent pill bar
                    Gdiplus::GraphicsPath ap;
                    add_rounded_rect(
                        ap,
                        static_cast<float>(r.left + sc(16)),
                        static_cast<float>(r.top + sc(14)),
                        static_cast<float>(sc(4)),
                        static_cast<float>(sc(16)),
                        2.0f
                    );
                    Gdiplus::SolidBrush abr(accent);
                    g.FillPath(&abr, &ap);

                    g.DrawString(
                        title, -1, &f_sec,
                        Gdiplus::PointF(static_cast<float>(r.left + sc(26)), static_cast<float>(r.top + sc(12))),
                        &br_white
                    );
                    if (tag && tag[0] != L'\0') {
                        g.DrawString(
                            tag, -1, &f_sub,
                            Gdiplus::PointF(static_cast<float>(r.left + sc(162)), static_cast<float>(r.top + sc(14))),
                            &br_muted
                        );
                    }
                };

                draw_card(rc_card1, L"Novo Servidor", L"Configure e inicie em segundo plano", Gdiplus::Color(255, 56, 189, 248));
                draw_card(rc_card2, L"Servidores Ativos", L"sincronizado em tempo real com erim-ftp-cli", Gdiplus::Color(255, 52, 211, 153));
                draw_card(rc_card3, L"Atividade", L"conexoes e transferencias em tempo real", Gdiplus::Color(255, 167, 139, 250));

                // Rounded input frames
                Gdiplus::SolidBrush in_bg(Gdiplus::Color(255, 11, 18, 32));
                Gdiplus::Pen        in_bd(Gdiplus::Color(255, 51, 65, 85), 1.0f);
                for (const auto& fr : input_frames) {
                    Gdiplus::GraphicsPath ip;
                    add_rounded_rect(
                        ip,
                        static_cast<float>(fr.left),
                        static_cast<float>(fr.top),
                        static_cast<float>(fr.right - fr.left),
                        static_cast<float>(fr.bottom - fr.top),
                        static_cast<float>(sc(7))
                    );
                    g.FillPath(&in_bg, &ip);
                    g.DrawPath(&in_bd, &ip);
                }

                // Subtle border around ListView & Logs box
                auto draw_ctrl_border = [&](HWND ctrl) {
                    RECT cr{};
                    GetWindowRect(ctrl, &cr);
                    MapWindowPoints(nullptr, hwnd, reinterpret_cast<LPPOINT>(&cr), 2);
                    Gdiplus::Pen bp(Gdiplus::Color(255, 39, 52, 73), 1.0f);
                    g.DrawRectangle(
                        &bp,
                        static_cast<int>(cr.left - 1),
                        static_cast<int>(cr.top - 1),
                        static_cast<int>((cr.right - cr.left) + 1),
                        static_cast<int>((cr.bottom - cr.top) + 1)
                    );
                };
                draw_ctrl_border(list_servers);
                draw_ctrl_border(edit_logs);

                // Custom bottom status bar
                Gdiplus::SolidBrush sb_bg(Gdiplus::Color(255, 11, 18, 32));
                g.FillRectangle(
                    &sb_bg,
                    static_cast<int>(rc_status.left),
                    static_cast<int>(rc_status.top),
                    static_cast<int>(rc_status.right - rc_status.left),
                    static_cast<int>(rc_status.bottom - rc_status.top)
                );
                Gdiplus::Pen sb_div(Gdiplus::Color(255, 39, 52, 73), 1.0f);
                g.DrawLine(&sb_div, 0, static_cast<int>(rc_status.top), cw, static_cast<int>(rc_status.top));

                float dot_r = static_cast<float>(sc(7)) * 0.5f;
                float sy    = static_cast<float>(rc_status.top) + static_cast<float>(rc_status.bottom - rc_status.top) * 0.5f;
                g.FillEllipse(
                    status_is_error ? &br_red : &br_emerald,
                    m, sy - dot_r, dot_r * 2.0f, dot_r * 2.0f
                );

                Gdiplus::StringFormat sf_l;
                sf_l.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                sf_l.SetTrimming(Gdiplus::StringTrimmingEllipsisCharacter);
                sf_l.SetFormatFlags(Gdiplus::StringFormatFlagsNoWrap);
                Gdiplus::RectF sb_text_rc(
                    m + static_cast<float>(sc(14)),
                    static_cast<float>(rc_status.top),
                    static_cast<float>(cw) - 2.0f * m - static_cast<float>(sc(160)),
                    static_cast<float>(rc_status.bottom - rc_status.top)
                );
                g.DrawString(
                    status_msg.c_str(), -1, &f_sub, sb_text_rc, &sf_l,
                    status_is_error ? &br_red : &br_muted
                );

                Gdiplus::StringFormat sf_r;
                sf_r.SetAlignment(Gdiplus::StringAlignmentFar);
                sf_r.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                Gdiplus::RectF sb_right_rc(
                    static_cast<float>(cw) - m - static_cast<float>(sc(150)),
                    static_cast<float>(rc_status.top),
                    static_cast<float>(sc(150)),
                    static_cast<float>(rc_status.bottom - rc_status.top)
                );
                g.DrawString(L"C++23 · Win32", -1, &f_sub, sb_right_rc, &sf_r, &br_muted);

                BitBlt(hdc, 0, 0, cw, ch, mem_dc, 0, 0, SRCCOPY);
                SelectObject(mem_dc, old_bm);
                DeleteObject(mem_bm);
                DeleteDC(mem_dc);
            }

            void draw_owner_button(const DRAWITEMSTRUCT* dis) {
                HWND     btn  = dis->hwndItem;
                BtnMeta* meta = get_btn_meta(btn);
                BtnStyle st   = meta ? meta->style : BtnStyle::Neutral;
                BtnIcon  ico  = meta ? meta->icon : BtnIcon::None;
                bool     hov  = meta && meta->hovered;
                bool     chk  = meta && meta->checked;
                bool     prs  = (dis->itemState & ODS_SELECTED) != 0;
                bool     disb = (dis->itemState & ODS_DISABLED) != 0;

                int w = dis->rcItem.right - dis->rcItem.left;
                int h = dis->rcItem.bottom - dis->rcItem.top;
                if (w <= 0 || h <= 0) return;

                HDC     mem_dc = CreateCompatibleDC(dis->hDC);
                HBITMAP mem_bm = CreateCompatibleBitmap(dis->hDC, w, h);
                HGDIOBJ old_bm = SelectObject(mem_dc, mem_bm);

                Gdiplus::Graphics g(mem_dc);
                g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
                g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

                // Background behind rounded corners (oversize by 1px to avoid AA seam)
                Gdiplus::Color bg_behind = (btn == btn_tray)
                                               ? Gdiplus::Color(255, 15, 23, 42)
                                               : Gdiplus::Color(255, 22, 32, 50);
                Gdiplus::SolidBrush card_bg(bg_behind);
                g.FillRectangle(&card_bg, -1, -1, w + 2, h + 2);

                std::wstring text = get_window_text(btn);
                Gdiplus::FontFamily ff(L"Segoe UI");
                Gdiplus::Font f_btn(
                    &ff, 9.0f,
                    (st == BtnStyle::Primary) ? Gdiplus::FontStyleBold : Gdiplus::FontStyleRegular,
                    Gdiplus::UnitPoint
                );

                if (st == BtnStyle::Toggle) {
                    // Sleek pill toggle switch + label
                    float sw_w = static_cast<float>(sc(34));
                    float sw_h = static_cast<float>(sc(18));
                    float sw_x = 1.0f;
                    float sw_y = (static_cast<float>(h) - sw_h) * 0.5f;

                    Gdiplus::GraphicsPath track;
                    add_rounded_rect(track, sw_x, sw_y, sw_w, sw_h, sw_h * 0.5f);
                    Gdiplus::Color track_col =
                        chk ? (hov ? Gdiplus::Color(255, 34, 211, 238) : Gdiplus::Color(255, 6, 182, 212))
                            : (hov ? Gdiplus::Color(255, 51, 65, 85) : Gdiplus::Color(255, 30, 41, 59));
                    Gdiplus::SolidBrush tbr(track_col);
                    g.FillPath(&tbr, &track);

                    Gdiplus::Pen tbd(
                        chk ? Gdiplus::Color(255, 56, 189, 248) : Gdiplus::Color(255, 71, 85, 105), 1.0f
                    );
                    g.DrawPath(&tbd, &track);

                    float knob = sw_h - 4.0f;
                    float kx   = chk ? (sw_x + sw_w - knob - 2.0f) : (sw_x + 2.0f);
                    Gdiplus::SolidBrush kbr(Gdiplus::Color(255, 248, 250, 252));
                    g.FillEllipse(&kbr, kx, sw_y + 2.0f, knob, knob);

                    Gdiplus::StringFormat sf;
                    sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                    Gdiplus::SolidBrush txt_br(
                        chk ? Gdiplus::Color(255, 248, 250, 252) : Gdiplus::Color(255, 203, 213, 225)
                    );
                    Gdiplus::RectF tr(
                        sw_x + sw_w + static_cast<float>(sc(8)), 0.0f,
                        static_cast<float>(w) - sw_w - static_cast<float>(sc(10)), static_cast<float>(h)
                    );
                    g.DrawString(text.c_str(), -1, &f_btn, tr, &sf, &txt_br);
                }
                else {
                    Gdiplus::GraphicsPath bp;
                    add_rounded_rect(bp, 0.5f, 0.5f, static_cast<float>(w) - 1.5f, static_cast<float>(h) - 1.5f, static_cast<float>(sc(7)));

                    Gdiplus::Color txt_col(255, 248, 250, 252);
                    Gdiplus::Color ico_col(255, 56, 189, 248);

                    if (st == BtnStyle::Primary) {
                        Gdiplus::Color c1 = disb ? Gdiplus::Color(255, 51, 65, 85)
                                                 : (prs ? Gdiplus::Color(255, 2, 132, 199)
                                                        : (hov ? Gdiplus::Color(255, 34, 211, 238)
                                                               : Gdiplus::Color(255, 6, 182, 212)));
                        Gdiplus::Color c2 = disb ? Gdiplus::Color(255, 30, 41, 59)
                                                 : (prs ? Gdiplus::Color(255, 3, 105, 161)
                                                        : (hov ? Gdiplus::Color(255, 14, 165, 233)
                                                               : Gdiplus::Color(255, 2, 132, 199)));
                        Gdiplus::LinearGradientBrush br(
                            Gdiplus::PointF(0.0f, 0.0f), Gdiplus::PointF(static_cast<float>(w), static_cast<float>(h)), c1, c2
                        );
                        g.FillPath(&br, &bp);
                        ico_col = Gdiplus::Color(255, 255, 255, 255);
                    }
                    else if (st == BtnStyle::Danger) {
                        Gdiplus::Color fill = prs ? Gdiplus::Color(255, 153, 27, 27)
                                                  : (hov ? Gdiplus::Color(255, 185, 28, 28)
                                                         : Gdiplus::Color(255, 48, 22, 30));
                        Gdiplus::Color brd  = hov ? Gdiplus::Color(255, 239, 68, 68)
                                                  : Gdiplus::Color(255, 127, 29, 29);
                        Gdiplus::SolidBrush br(fill);
                        Gdiplus::Pen        pen(brd, 1.0f);
                        g.FillPath(&br, &bp);
                        g.DrawPath(&pen, &bp);
                        ico_col = hov ? Gdiplus::Color(255, 255, 255, 255)
                                      : Gdiplus::Color(255, 248, 113, 113);
                        txt_col = hov ? Gdiplus::Color(255, 255, 255, 255)
                                      : Gdiplus::Color(255, 254, 202, 202);
                    }
                    else {
                        Gdiplus::Color fill = prs ? Gdiplus::Color(255, 15, 23, 42)
                                                  : (hov ? Gdiplus::Color(255, 42, 56, 78)
                                                         : Gdiplus::Color(255, 30, 41, 59));
                        Gdiplus::Color brd  = hov ? Gdiplus::Color(255, 71, 85, 105)
                                                  : Gdiplus::Color(255, 51, 65, 85);
                        Gdiplus::SolidBrush br(fill);
                        Gdiplus::Pen        pen(brd, 1.0f);
                        g.FillPath(&br, &bp);
                        g.DrawPath(&pen, &bp);
                        ico_col = Gdiplus::Color(255, 56, 189, 248);
                    }

                    // Measure text to center icon + text cleanly (supports icon-only buttons)
                    Gdiplus::RectF bounds;
                    if (!text.empty()) {
                        g.MeasureString(text.c_str(), -1, &f_btn, Gdiplus::PointF(0, 0), &bounds);
                    }
                    float ico_sz  = (ico == BtnIcon::None) ? 0.0f : static_cast<float>(sc(14));
                    float ico_gap = (ico == BtnIcon::None || text.empty()) ? 0.0f : static_cast<float>(sc(6));
                    float total_w = ico_sz + ico_gap + (text.empty() ? 0.0f : bounds.Width);
                    float start_x = max(static_cast<float>(sc(4)), (static_cast<float>(w) - total_w) * 0.5f);

                    if (ico != BtnIcon::None) {
                        draw_vector_icon(
                            g, ico, start_x, (static_cast<float>(h) - ico_sz) * 0.5f, ico_sz, ico_col
                        );
                    }

                    if (!text.empty()) {
                        Gdiplus::StringFormat sf;
                        sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
                        Gdiplus::SolidBrush tbr(txt_col);
                        Gdiplus::RectF tr(
                            start_x + ico_sz + ico_gap, 0.0f,
                            static_cast<float>(w) - (start_x + ico_sz + ico_gap), static_cast<float>(h)
                        );
                        g.DrawString(text.c_str(), -1, &f_btn, tr, &sf, &tbr);
                    }
                }

                BitBlt(dis->hDC, dis->rcItem.left, dis->rcItem.top, w, h, mem_dc, 0, 0, SRCCOPY);
                SelectObject(mem_dc, old_bm);
                DeleteObject(mem_bm);
                DeleteDC(mem_dc);
            }

            std::optional<erim::reg::ServerRecord> get_selected_record() const {
                int idx = ListView_GetNextItem(list_servers, -1, LVNI_SELECTED);
                if (idx < 0 || static_cast<size_t>(idx) >= records.size()) {
                    return std::nullopt;
                }
                return records[static_cast<size_t>(idx)];
            }

            void refresh_list(bool update_status_msg = false) {
                uint16_t prev_port = 0;
                if (auto sel = get_selected_record()) {
                    prev_port = sel->port;
                }

                size_t prev_count = records.size();
                records           = erim::reg::load_active_records();
                SendMessageW(list_servers, WM_SETREDRAW, FALSE, 0);
                ListView_DeleteAllItems(list_servers);

                int reselect_idx = -1;
                for (size_t i = 0; i < records.size(); ++i) {
                    const auto& r = records[i];
                    if (prev_port != 0 && r.port == prev_port) {
                        reselect_idx = static_cast<int>(i);
                    }

                    int img_idx = (r.mode == "ftps") ? 1 : (r.mode == "sftp" ? 2 : 0);

                    std::wstring wmode  = utf8_to_wide(r.mode);
                    std::wstring wport  = std::to_wstring(r.port);
                    std::wstring wpid   = std::to_wstring(r.pid);
                    std::wstring wusers = utf8_to_wide(r.users_summary);
                    std::wstring wurl   = utf8_to_wide(
                        r.mode + "://" + lan_ip + ":" + std::to_string(r.port)
                    );
                    std::wstring wdir   = utf8_to_wide(r.dir);

                    LVITEMW item{};
                    item.mask    = LVIF_TEXT | LVIF_IMAGE;
                    item.iItem   = static_cast<int>(i);
                    item.iImage  = img_idx;
                    item.pszText = wmode.data();
                    ListView_InsertItem(list_servers, &item);

                    ListView_SetItemText(list_servers, static_cast<int>(i), 1, wport.data());
                    ListView_SetItemText(list_servers, static_cast<int>(i), 2, wpid.data());
                    ListView_SetItemText(list_servers, static_cast<int>(i), 3, wusers.data());
                    ListView_SetItemText(list_servers, static_cast<int>(i), 4, wurl.data());
                    ListView_SetItemText(list_servers, static_cast<int>(i), 5, wdir.data());
                }

                if (reselect_idx >= 0) {
                    ListView_SetItemState(
                        list_servers, reselect_idx,
                        LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED
                    );
                }

                SendMessageW(list_servers, WM_SETREDRAW, TRUE, 0);
                InvalidateRect(list_servers, nullptr, FALSE);

                if (prev_count != records.size()) {
                    RECT hdr_rc{0, 0, 3000, sc(70)};
                    InvalidateRect(hwnd, &hdr_rc, FALSE);
                    update_tray_tooltip();
                }

                refresh_logs();

                if (update_status_msg) {
                    set_status(L"Lista de servidores e logs atualizados.");
                }
            }

            void reload_presets_combo() {
                presets = erim::presets::load_presets();
                SendMessageW(combo_presets, CB_RESETCONTENT, 0, 0);
                SendMessageW(
                    combo_presets, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"(selecionar)")
                );
                for (const auto& p : presets) {
                    std::wstring wn = utf8_to_wide(p.name);
                    SendMessageW(combo_presets, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(wn.c_str()));
                }
                SendMessageW(combo_presets, CB_SETCURSEL, 0, 0);
            }

            void on_preset_selected() {
                int idx = static_cast<int>(SendMessageW(combo_presets, CB_GETCURSEL, 0, 0));
                if (idx <= 0 || static_cast<size_t>(idx - 1) >= presets.size()) return;
                const auto& p = presets[static_cast<size_t>(idx - 1)];
                SetWindowTextW(edit_dir, utf8_to_wide(p.dir).c_str());
                SetWindowTextW(edit_users_spec, utf8_to_wide(p.users_spec).c_str());
                int m = (p.mode == "ftps") ? 1 : (p.mode == "sftp" ? 2 : 0);
                SendMessageW(combo_mode, CB_SETCURSEL, static_cast<WPARAM>(m), 0);
                SetWindowTextW(edit_port, std::to_wstring(p.port).c_str());
                set_status(L"Favorito carregado: " + utf8_to_wide(p.name));
            }

            void on_save_preset() {
                std::wstring wdir  = get_window_text(edit_dir);
                std::wstring wspec = get_window_text(edit_users_spec);
                std::wstring wport = get_window_text(edit_port);

                int         m_idx = static_cast<int>(SendMessageW(combo_mode, CB_GETCURSEL, 0, 0));
                std::string mode  = (m_idx == 1) ? "ftps" : (m_idx == 2 ? "sftp" : "ftp");

                uint16_t port = (m_idx == 2) ? 2222 : 2121;
                try {
                    unsigned long p = std::stoul(wport);
                    if (p >= 1 && p <= 65535) port = static_cast<uint16_t>(p);
                }
                catch (...) {}

                std::filesystem::path dp(wdir);
                std::string           folder_name = wide_to_utf8(dp.filename().wstring());
                if (folder_name.empty()) folder_name = wide_to_utf8(wdir);

                erim::presets::ServerPreset pr;
                pr.name       = folder_name + " (" + mode + ":" + std::to_string(port) + ")";
                pr.dir        = wide_to_utf8(wdir);
                pr.users_spec = wide_to_utf8(wspec);
                pr.mode       = mode;
                pr.port       = port;
                erim::presets::save_preset(pr);

                reload_presets_combo();
                set_status(L"Favorito salvo: " + utf8_to_wide(pr.name));
            }

            void on_delete_preset() {
                int idx = static_cast<int>(SendMessageW(combo_presets, CB_GETCURSEL, 0, 0));
                if (idx <= 0 || static_cast<size_t>(idx - 1) >= presets.size()) {
                    set_status(L"Selecione um favorito para excluir.", true);
                    return;
                }
                std::string name = presets[static_cast<size_t>(idx - 1)].name;
                erim::presets::delete_preset(name);
                reload_presets_combo();
                set_status(L"Favorito removido: " + utf8_to_wide(name));
            }

            void on_qr_code() {
                auto sel = get_selected_record();
                if (!sel) {
                    set_status(L"Selecione um servidor na lista para gerar o QR Code.", true);
                    return;
                }
                std::string  url = sel->mode + "://" + lan_ip + ":" + std::to_string(sel->port);
                std::wstring sub = L"Contas: " + utf8_to_wide(sel->users_summary);
                show_qr_popup(hwnd, url, sub);
                set_status(L"QR Code exibido para " + utf8_to_wide(url));
            }

            void refresh_logs() {
                auto        lines = erim::logs::read_recent_lines(80);
                std::string joined;
                if (lines.empty()) {
                    joined = "Aguardando conexoes e transferencias...";
                }
                else {
                    for (size_t i = 0; i < lines.size(); ++i) {
                        if (i > 0) joined += "\r\n";
                        joined += lines[i];
                    }
                }
                if (joined == last_log_snapshot) return;
                last_log_snapshot = joined;
                std::wstring wtxt = utf8_to_wide(joined);
                SetWindowTextW(edit_logs, wtxt.c_str());
                int len = GetWindowTextLengthW(edit_logs);
                SendMessageW(edit_logs, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
                SendMessageW(edit_logs, EM_SCROLLCARET, 0, 0);
            }

            void on_clear_logs() {
                erim::logs::clear_logs();
                last_log_snapshot.clear();
                refresh_logs();
                set_status(L"Historico de logs limpo.");
            }

            void on_hide_to_tray() {
                ShowWindow(hwnd, SW_HIDE);
            }

            void toggle_visibility_from_tray() {
                if (IsWindowVisible(hwnd) && !IsIconic(hwnd)) {
                    ShowWindow(hwnd, SW_HIDE);
                }
                else {
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                }
            }

            void show_tray_menu() {
                HMENU menu = CreatePopupMenu();
                if (!menu) return;
                AppendMenuW(
                    menu, MF_STRING, kMenuTrayToggle,
                    IsWindowVisible(hwnd) ? L"Ocultar erim-ftp-gui" : L"Abrir erim-ftp-gui"
                );
                AppendMenuW(menu, MF_STRING, kMenuTrayStopAll, L"Parar Todos os Servidores");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, kMenuTrayExit, L"Sair");

                POINT pt{};
                GetCursorPos(&pt);
                SetForegroundWindow(hwnd);
                TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, nullptr);
                DestroyMenu(menu);
            }

            void on_mode_changed() {
                int          sel      = static_cast<int>(SendMessageW(combo_mode, CB_GETCURSEL, 0, 0));
                std::wstring cur_port = get_window_text(edit_port);
                if (sel == 2 && cur_port == L"2121") {
                    SetWindowTextW(edit_port, L"2222");
                }
                else if ((sel == 0 || sel == 1) && cur_port == L"2222") {
                    SetWindowTextW(edit_port, L"2121");
                }
            }

            void on_clear_users() {
                SetWindowTextW(edit_users_spec, L"");
                set_status(L"Campo de contas limpo (vazio usa o padrao ::r).");
            }

            void on_add_rule() {
                std::string u    = wide_to_utf8(get_window_text(edit_add_user));
                std::string p    = wide_to_utf8(get_window_text(edit_add_pass));
                int         pidx = static_cast<int>(SendMessageW(combo_add_perm, CB_GETCURSEL, 0, 0));
                std::string perm = (pidx == 1) ? "rw" : "r";

                std::string entry;
                if (u.empty() && p.empty()) {
                    entry = "::" + perm;
                }
                else if (p.empty()) {
                    entry = (perm == "rw") ? (u + "::rw") : u;
                }
                else {
                    entry = (perm == "rw") ? (u + ":" + p + ":rw") : (u + ":" + p + ":r");
                }

                std::vector<erim::auth::UserRule> check;
                std::string                       err;
                if (!erim::auth::parse_user_rules(entry, check, err)) {
                    std::wstring werr = utf8_to_wide(err);
                    set_status(werr, true);
                    MessageBoxW(hwnd, werr.c_str(), L"Regra invalida", MB_OK | MB_ICONWARNING);
                    return;
                }

                std::wstring cur = get_window_text(edit_users_spec);
                std::wstring add = utf8_to_wide(entry);
                if (cur.empty()) {
                    cur = add;
                }
                else {
                    cur += L"," + add;
                }
                SetWindowTextW(edit_users_spec, cur.c_str());
                SetWindowTextW(edit_add_user, L"");
                SetWindowTextW(edit_add_pass, L"");
                set_status(L"Regra adicionada: " + add);
            }

            void on_browse_folder() {
                std::wstring picked;
                if (browse_for_folder(hwnd, picked)) {
                    SetWindowTextW(edit_dir, picked.c_str());
                }
            }

            void on_start_server() {
                std::wstring wdir  = get_window_text(edit_dir);
                std::wstring wspec = get_window_text(edit_users_spec);
                std::wstring wport = get_window_text(edit_port);

                std::vector<erim::auth::UserRule> rules;
                std::string                       parse_err;
                if (!erim::auth::parse_user_rules(wide_to_utf8(wspec), rules, parse_err)) {
                    std::wstring werr = utf8_to_wide(parse_err);
                    set_status(werr, true);
                    MessageBoxW(hwnd, werr.c_str(), L"Contas invalidas", MB_OK | MB_ICONWARNING);
                    return;
                }

                uint16_t port = 0;
                try {
                    unsigned long p = std::stoul(wport);
                    if (p < 1 || p > 65535) throw std::out_of_range("port");
                    port = static_cast<uint16_t>(p);
                }
                catch (...) {
                    set_status(L"Porta invalida (use 1..65535).", true);
                    MessageBoxW(
                        hwnd, L"Porta invalida. Use um numero entre 1 e 65535.",
                        L"erim-ftp-gui", MB_OK | MB_ICONWARNING
                    );
                    return;
                }

                int             mode_idx = static_cast<int>(SendMessageW(combo_mode, CB_GETCURSEL, 0, 0));
                erim::cli::Mode mode     = erim::cli::Mode::Ftp;
                if (mode_idx == 1) mode = erim::cli::Mode::Ftps;
                else if (mode_idx == 2) mode = erim::cli::Mode::Sftp;

                erim::launcher::StartRequest req;
                req.mode  = mode;
                req.port  = port;
                req.users = std::move(rules);
                req.dir   = std::filesystem::path(wdir);

                set_status(L"Iniciando servidor...");
                EnableWindow(btn_start, FALSE);
                auto res = erim::launcher::start_server_daemon(req);
                EnableWindow(btn_start, TRUE);

                if (!res.ok) {
                    std::wstring werr = utf8_to_wide(res.error);
                    set_status(L"Erro: " + werr, true);
                    MessageBoxW(hwnd, werr.c_str(), L"Erro ao iniciar", MB_OK | MB_ICONERROR);
                    return;
                }

                lan_ip = res.lan_ip;
                refresh_list(false);
                std::wstring url = utf8_to_wide(
                    res.record.mode + "://" + res.lan_ip + ":" + std::to_string(res.record.port)
                );
                set_status(L"Servidor iniciado em " + url);
            }

            void on_copy_url() {
                auto sel = get_selected_record();
                if (!sel) {
                    set_status(L"Selecione um servidor na lista para copiar a URL.", true);
                    return;
                }
                std::wstring url = utf8_to_wide(
                    sel->mode + "://" + lan_ip + ":" + std::to_string(sel->port)
                );
                if (copy_text_to_clipboard(hwnd, url)) {
                    set_status(L"URL copiada para a area de transferencia: " + url);
                }
            }

            void on_open_folder() {
                auto sel = get_selected_record();
                if (!sel) {
                    set_status(L"Selecione um servidor na lista para abrir a pasta.", true);
                    return;
                }
                std::wstring wdir = utf8_to_wide(sel->dir);
                ShellExecuteW(hwnd, L"open", wdir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }

            void on_stop_selected() {
                auto sel = get_selected_record();
                if (!sel) {
                    set_status(L"Selecione um servidor na lista para encerrar.", true);
                    return;
                }
                std::string msg;
                bool        ok = erim::launcher::stop_server_by_port(sel->port, msg);
                refresh_list(false);
                set_status(utf8_to_wide(msg), !ok);
            }

            void on_stop_all() {
                if (records.empty()) {
                    set_status(L"Nenhum servidor ativo para encerrar.");
                    return;
                }
                std::string msg;
                erim::launcher::stop_all_servers(msg);
                refresh_list(false);
                set_status(utf8_to_wide(msg));
            }
        };

        LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
            auto* st = reinterpret_cast<AppState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

            switch (msg) {
                case WM_CREATE: {
                    auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
                    st       = static_cast<AppState*>(cs->lpCreateParams);
                    st->hwnd = hwnd;
                    st->dpi  = GetDpiForWindow(hwnd);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));

                    // Immersive dark Windows 11 title bar + matching caption color
                    BOOL     use_dark = TRUE;
                    COLORREF cap_col  = kColBg;
                    COLORREF txt_col  = kColText;
                    COLORREF brd_col  = RGB(39, 52, 73);
                    DwmSetWindowAttribute(hwnd, 20, &use_dark, sizeof(use_dark));
                    DwmSetWindowAttribute(hwnd, 35, &cap_col, sizeof(cap_col));
                    DwmSetWindowAttribute(hwnd, 36, &txt_col, sizeof(txt_col));
                    DwmSetWindowAttribute(hwnd, 34, &brd_col, sizeof(brd_col));

                    st->init_controls(cs->hInstance);

                    RECT rc{};
                    GetClientRect(hwnd, &rc);
                    st->layout(rc.right - rc.left, rc.bottom - rc.top);
                    st->refresh_list(false);
                    SetTimer(hwnd, kTimerRefresh, 2000, nullptr);
                    return 0;
                }
                case WM_ERASEBKGND:
                    return 1;

                case WM_PAINT: {
                    PAINTSTRUCT ps{};
                    HDC         hdc = BeginPaint(hwnd, &ps);
                    if (st) st->paint_window(hdc);
                    EndPaint(hwnd, &ps);
                    return 0;
                }
                case WM_DRAWITEM:
                    if (st) {
                        st->draw_owner_button(reinterpret_cast<const DRAWITEMSTRUCT*>(lp));
                        return TRUE;
                    }
                    break;

                case WM_CTLCOLORSTATIC:
                    if (st) {
                        HDC  hdc  = reinterpret_cast<HDC>(wp);
                        HWND ctrl = reinterpret_cast<HWND>(lp);
                        if (ctrl == st->edit_logs) {
                            SetTextColor(hdc, RGB(203, 213, 225));
                            SetBkColor(hdc, kColInput);
                            return reinterpret_cast<LRESULT>(st->br_input);
                        }
                        SetTextColor(hdc, kColMuted);
                        SetBkColor(hdc, kColCard);
                        return reinterpret_cast<LRESULT>(st->br_card);
                    }
                    break;

                case WM_CTLCOLOREDIT:
                case WM_CTLCOLORLISTBOX:
                    if (st) {
                        HDC hdc = reinterpret_cast<HDC>(wp);
                        SetTextColor(hdc, kColText);
                        SetBkColor(hdc, kColInput);
                        return reinterpret_cast<LRESULT>(st->br_input);
                    }
                    break;

                case WM_SIZE:
                    if (st) st->layout(LOWORD(lp), HIWORD(lp));
                    return 0;

                case WM_GETMINMAXINFO: {
                    auto* mmi             = reinterpret_cast<MINMAXINFO*>(lp);
                    UINT  dpi             = st ? st->dpi : 96;
                    mmi->ptMinTrackSize.x = MulDiv(900, static_cast<int>(dpi), 96);
                    mmi->ptMinTrackSize.y = MulDiv(660, static_cast<int>(dpi), 96);
                    return 0;
                }
                case kMsgTrayIcon:
                    if (st) {
                        if (lp == WM_LBUTTONDBLCLK) {
                            st->toggle_visibility_from_tray();
                        }
                        else if (lp == WM_RBUTTONUP) {
                            st->show_tray_menu();
                        }
                    }
                    return 0;

                case WM_TIMER:
                    if (st && wp == kTimerRefresh) {
                        st->refresh_list(false);
                    }
                    return 0;

                case WM_COMMAND: {
                    if (!st) break;
                    int id   = LOWORD(wp);
                    int code = HIWORD(wp);
                    if (id == kIdBtnBrowse && code == BN_CLICKED) st->on_browse_folder();
                    else if (id == kIdBtnClearUsers && code == BN_CLICKED) st->on_clear_users();
                    else if (id == kIdBtnAddRule && code == BN_CLICKED) st->on_add_rule();
                    else if (id == kIdComboMode && code == CBN_SELCHANGE) st->on_mode_changed();
                    else if (id == kIdComboPresets && code == CBN_SELCHANGE) st->on_preset_selected();
                    else if (id == kIdBtnSavePreset && code == BN_CLICKED) st->on_save_preset();
                    else if (id == kIdBtnDelPreset && code == BN_CLICKED) st->on_delete_preset();
                    else if (id == kIdBtnStart && code == BN_CLICKED) st->on_start_server();
                    else if (id == kIdBtnCopyUrl && code == BN_CLICKED) st->on_copy_url();
                    else if (id == kIdBtnQrCode && code == BN_CLICKED) st->on_qr_code();
                    else if (id == kIdBtnOpenFolder && code == BN_CLICKED) st->on_open_folder();
                    else if (id == kIdBtnRefresh && code == BN_CLICKED) st->refresh_list(true);
                    else if (id == kIdBtnStopOne && code == BN_CLICKED) st->on_stop_selected();
                    else if (id == kIdBtnStopAll && code == BN_CLICKED) st->on_stop_all();
                    else if (id == kIdBtnClearLogs && code == BN_CLICKED) st->on_clear_logs();
                    else if (id == kIdBtnTray && code == BN_CLICKED) st->on_hide_to_tray();
                    else if (id == static_cast<int>(kMenuTrayToggle)) st->toggle_visibility_from_tray();
                    else if (id == static_cast<int>(kMenuTrayStopAll)) st->on_stop_all();
                    else if (id == static_cast<int>(kMenuTrayExit)) DestroyWindow(hwnd);
                    return 0;
                }
                case WM_NOTIFY: {
                    if (!st) break;
                    auto* nm = reinterpret_cast<NMHDR*>(lp);
                    if (nm->idFrom == kIdListServers && nm->code == NM_DBLCLK) {
                        st->on_copy_url();
                        return 0;
                    }
                    if (nm->idFrom == kIdListServers && nm->code == NM_CUSTOMDRAW) {
                        auto* cd = reinterpret_cast<NMLVCUSTOMDRAW*>(lp);
                        if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) {
                            return CDRF_NOTIFYITEMDRAW;
                        }
                        if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                            return CDRF_NOTIFYSUBITEMDRAW;
                        }
                        if (cd->nmcd.dwDrawStage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM)) {
                            size_t row = static_cast<size_t>(cd->nmcd.dwItemSpec);
                            cd->clrTextBk = (row % 2 == 0) ? kColRowA : kColRowB;
                            cd->clrText   = kColText;

                            if (row < st->records.size()) {
                                const auto& rec = st->records[row];
                                if (cd->iSubItem == 0) {
                                    cd->clrText = (rec.mode == "ftps")
                                                      ? kColEmerald
                                                      : (rec.mode == "sftp" ? kColViolet : kColCyan);
                                }
                                else if (cd->iSubItem == 3) {
                                    bool has_rw = rec.users_summary.find("rw") != std::string::npos;
                                    cd->clrText = has_rw ? kColEmerald : kColAmber;
                                }
                                else if (cd->iSubItem == 4) {
                                    cd->clrText = kColCyan;
                                }
                            }
                            return CDRF_NEWFONT;
                        }
                    }
                    // Dark custom draw for ListView header (crisp high-contrast titles)
                    HWND hdr = ListView_GetHeader(st->list_servers);
                    if (hdr && nm->hwndFrom == hdr && nm->code == NM_CUSTOMDRAW) {
                        auto* hcd = reinterpret_cast<NMCUSTOMDRAW*>(lp);
                        if (hcd->dwDrawStage == CDDS_PREPAINT) {
                            return CDRF_NOTIFYITEMDRAW;
                        }
                        if (hcd->dwDrawStage == CDDS_ITEMPREPAINT) {
                            HBRUSH hbr = CreateSolidBrush(kColHeaderBg);
                            FillRect(hcd->hdc, &hcd->rc, hbr);
                            DeleteObject(hbr);

                            HPEN div_pen = CreatePen(PS_SOLID, 1, RGB(51, 65, 85));
                            HGDIOBJ old_pen = SelectObject(hcd->hdc, div_pen);
                            MoveToEx(hcd->hdc, hcd->rc.left, hcd->rc.bottom - 1, nullptr);
                            LineTo(hcd->hdc, hcd->rc.right, hcd->rc.bottom - 1);
                            MoveToEx(hcd->hdc, hcd->rc.right - 1, hcd->rc.top + 4, nullptr);
                            LineTo(hcd->hdc, hcd->rc.right - 1, hcd->rc.bottom - 4);
                            SelectObject(hcd->hdc, old_pen);
                            DeleteObject(div_pen);

                            wchar_t col_text[128]{};
                            HDITEMW hdi{};
                            hdi.mask       = HDI_TEXT;
                            hdi.pszText    = col_text;
                            hdi.cchTextMax = 128;
                            Header_GetItem(hdr, static_cast<int>(hcd->dwItemSpec), &hdi);

                            HGDIOBJ old_font = SelectObject(hcd->hdc, st->font_bold);
                            SetBkMode(hcd->hdc, TRANSPARENT);
                            SetTextColor(hcd->hdc, RGB(226, 232, 240));
                            RECT tr = hcd->rc;
                            tr.left += st->sc(8);
                            tr.right -= st->sc(4);
                            DrawTextW(hcd->hdc, col_text, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                            SelectObject(hcd->hdc, old_font);
                            return CDRF_SKIPDEFAULT;
                        }
                    }
                    break;
                }
                case WM_DESTROY:
                    KillTimer(hwnd, kTimerRefresh);
                    if (st) st->destroy_resources();
                    PostQuitMessage(0);
                    return 0;

                default:
                    break;
            }
            return DefWindowProcW(hwnd, msg, wp, lp);
        }
    } // namespace

    int run_gui_app() {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

        Gdiplus::GdiplusStartupInput gdip_in{};
        ULONG_PTR                    gdip_token = 0;
        if (Gdiplus::GdiplusStartup(&gdip_token, &gdip_in, nullptr) != Gdiplus::Ok) {
            return 1;
        }

        HRESULT com_hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

        INITCOMMONCONTROLSEX icc{};
        icc.dwSize = sizeof(icc);
        icc.dwICC  = ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES;
        InitCommonControlsEx(&icc);

        AppState state;
        {
            erim::net::NetGuard ng;
            state.lan_ip = erim::net::get_local_lan_ip();
        }

        HINSTANCE      hinst      = GetModuleHandleW(nullptr);
        const wchar_t* kClassName = L"ErimFtpGuiWindowClass";

        HICON ico_big = static_cast<HICON>(LoadImageW(
            hinst, MAKEINTRESOURCEW(IDI_ERIM_APP_ICON), IMAGE_ICON, 48, 48, LR_DEFAULTCOLOR
        ));
        HICON ico_sm = static_cast<HICON>(LoadImageW(
            hinst, MAKEINTRESOURCEW(IDI_ERIM_APP_ICON), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR
        ));

        WNDCLASSEXW wc{};
        wc.cbSize        = sizeof(wc);
        wc.style         = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc   = wnd_proc;
        wc.hInstance     = hinst;
        wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = nullptr;
        wc.lpszClassName = kClassName;
        wc.hIcon         = ico_big ? ico_big : LoadIconW(nullptr, IDI_APPLICATION);
        wc.hIconSm       = ico_sm ? ico_sm : LoadIconW(nullptr, IDI_APPLICATION);

        if (!RegisterClassExW(&wc)) {
            if (SUCCEEDED(com_hr)) CoUninitialize();
            Gdiplus::GdiplusShutdown(gdip_token);
            return 1;
        }

        UINT sys_dpi = GetDpiForSystem();
        int  scr_w   = GetSystemMetrics(SM_CXSCREEN);
        int  scr_h   = GetSystemMetrics(SM_CYSCREEN);
        int  init_w  = min(scr_w - 40, MulDiv(980, static_cast<int>(sys_dpi), 96));
        int  init_h  = min(scr_h - 60, MulDiv(770, static_cast<int>(sys_dpi), 96));
        int  pos_x   = max(0, (scr_w - init_w) / 2);
        int  pos_y   = max(0, (scr_h - init_h) / 2);

        HWND hwnd = CreateWindowExW(
            0,
            kClassName,
            kWindowTitle,
            WS_OVERLAPPEDWINDOW,
            pos_x, pos_y, init_w, init_h,
            nullptr, nullptr, hinst, &state
        );
        if (!hwnd) {
            if (SUCCEEDED(com_hr)) CoUninitialize();
            Gdiplus::GdiplusShutdown(gdip_token);
            return 1;
        }

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            if (!IsDialogMessageW(hwnd, &msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        if (SUCCEEDED(com_hr)) CoUninitialize();
        Gdiplus::GdiplusShutdown(gdip_token);
        return static_cast<int>(msg.wParam);
    }
}
