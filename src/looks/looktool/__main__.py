"""Run with python -m looktool. All commands are offline."""
import argparse
import json
from pathlib import Path
import sys

import numpy as np

from . import __version__
from . import calibration, firmware, native, project
from .references import Cube, DcpLook, fingerprint


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def write_json(path, data):
    Path(path).write_text(json.dumps(data,indent=2,ensure_ascii=False,allow_nan=False)+"\n",encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version=__version__)
    sub = parser.add_subparsers(dest="command",required=True)
    p = sub.add_parser("inspect")
    p.add_argument("source",type=Path)
    p = sub.add_parser("plan")
    p.add_argument("project",type=Path)
    p = sub.add_parser("check-bindings")
    p.add_argument("project",type=Path)
    p.add_argument("bindings",type=Path)
    p = sub.add_parser("calibrate")
    p.add_argument("patches",type=Path,help="NPZ: st_rgb, linear_prophoto, split (0 train, 1 holdout)")
    p.add_argument("response",type=Path,help="JSON with response_matrix and evidence")
    p.add_argument("output",type=Path)
    p = sub.add_parser("fit")
    p.add_argument("project",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--samples",type=int,default=12000)
    p = sub.add_parser("prepare-transition")
    p.add_argument("candidate",type=Path)
    p.add_argument("ap",type=Path)
    p.add_argument("cp",type=Path)
    p.add_argument("bindings",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--layout",choices=["three-preview-v2","full7-v4"],default="three-preview-v2")
    p = sub.add_parser("prepare-preview-retry",help="Exact switch-v2 to native LUT-upload gating; no USB",
                       description="Prepare native LUT-upload gating from the exact historical switch-v2 source; no USB.")
    p.add_argument("ap",type=Path)
    p.add_argument("cp",type=Path)
    p.add_argument("output",type=Path)
    p = sub.add_parser("prepare-six-program",help="Pinned three-look to guarded six-look programs; integration still required")
    p.add_argument("candidate",type=Path)
    p.add_argument("ap",type=Path)
    p.add_argument("cp",type=Path)
    p.add_argument("native_cp",type=Path)
    p.add_argument("bindings",type=Path)
    p.add_argument("output",type=Path)
    p = sub.add_parser("screen-patches",help="Generate Sony playback solid-color JPEG test patches via Pillow + ExifTool")
    p.add_argument("donor",type=Path,help="Sony camera JPEG donor for EXIF/XMP metadata transfer")
    p.add_argument("output",type=Path,help="Destination directory for numbered JPEGs and patches.json")
    p.add_argument("--preset",choices=["blog30","grayscale18","primaries9"],default="blog30")
    p.add_argument("--patches-json",type=Path,default=None,help="Custom RGB patch list JSON")
    p.add_argument("--width",type=int,default=1920)
    p.add_argument("--height",type=int,default=1080)
    p.add_argument("--match-donor-size",action="store_true")
    p.add_argument("--color-space",choices=["srgb","adobe_rgb"],default="srgb")
    p.add_argument("--prefix",default="DSC")
    p.add_argument("--start-index",type=int,default=1)
    p.add_argument("--quality",type=int,default=98)
    p.add_argument("--exiftool",type=Path,default=None)
    p.add_argument("--allow-download",action="store_true")
    p.add_argument("--overwrite",action="store_true")
    p = sub.add_parser("screen-color",help="Inspect or apply rear-LCD core color calibration to A7C II 2.01 cpapp-b.bin")
    p.add_argument("cp",type=Path)
    p.add_argument("--output",type=Path,default=None,help="Write modified cpapp-b.bin here; omit to inspect only")
    p.add_argument("--disable",action="store_true",help="Restore stock bytes cleanly")
    p.add_argument("--temp-ab",type=float,default=None,help="White point A-B, -10..10 (A/warm positive, 5 mired per step)")
    p.add_argument("--tint-gm",type=float,default=None,help="White point G-M, -10..10 (M positive, 0.002 Duv per step)")
    p.add_argument("--saturation",type=float,default=None)
    p.add_argument("--hue",type=float,default=None,help="Hue rotation in degrees around Rec.709 luma, -15..15")
    p.add_argument("--contrast",type=float,default=None,help="Mid-tone S-curve, -5..5; black and white stay fixed")
    p.add_argument("--rgb-trim",type=float,nargs=3,metavar=("R","G","B"),default=None,help="Per-channel trim in percent (25..100) after white balance")
    p.add_argument("--gamma",default=None)
    p.add_argument("--config-json",type=Path,default=None)
    p.add_argument("--in-camera-menu",action="store_true",help="Inspect or normalize with live in-camera menu mode")
    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            source = args.source
            if source.suffix.lower() == ".a7look":
                from . import lookfile
                result = lookfile.inventory(lookfile.read(source))
            elif source.suffix.lower() == ".dcp":
                result = DcpLook(source).inventory()
            else:
                cube = Cube(source)
                result = {"sha256":cube.sha256,"size":len(cube.values),"domain_min":cube.minimum.tolist(),"domain_max":cube.maximum.tolist()}
        elif args.command in ("plan","check-bindings"):
            data,_ = project.load(args.project)
            result = project.slot_plan(data)
            if args.command == "check-bindings":
                project.check_bindings(result,read_json(args.bindings))
                result["bindings_match"] = True
        elif args.command == "calibrate":
            if args.output.exists():
                raise ValueError("Preserve existing calibration output")
            response = read_json(args.response)
            with np.load(args.patches,allow_pickle=False) as pairs:
                result = calibration.fit(pairs["st_rgb"],pairs["linear_prophoto"],pairs["split"],response["response_matrix"],response["evidence"])
            result["patches_sha256"] = fingerprint(args.patches)
            write_json(args.output,result)
        elif args.command == "fit":
            data,base = project.load(args.project)
            model_path = base/data["calibration"]
            model = calibration.validate(read_json(model_path))
            if args.output.exists():
                raise ValueError("Use a new candidate output directory")
            prepared = []
            for entry in data["slots"]:
                render,provenance = project.reference(entry,base,model)
                raw,report = native.fit_reference(render,model["response_matrix"],seed=201+entry["slot"],count=args.samples)
                prepared.append((entry,raw,{"slot":entry["slot"],"name":entry["name"],"required_base":"ST","source":provenance,
                                           "attribution":entry["source"]["attribution"],"raw_sha256":firmware.sha(raw),"fit":report}))
                print("Fitted slot "+str(entry["slot"])+": "+entry["name"],file=sys.stderr,flush=True)
            args.output.mkdir(parents=True)
            result = {"schema":"a7c2-look-candidate/1","version":__version__,"status":"OFFLINE_REFERENCE_FIT_REQUIRES_HARDWARE_INTEGRATION",
                      "project_sha256":fingerprint(args.project),"calibration_sha256":fingerprint(model_path),
                      "slot_plan":project.slot_plan(data),"looks":[item[2] for item in prepared],"camera_io":False,
                      "actual_photos_or_live_preview_verified":False}
            for entry,raw,report in prepared:
                (args.output/("slot"+str(entry["slot"])+".raw-s8.bin")).write_bytes(raw)
            write_json(args.output/"candidate.json",result)
        elif args.command == "prepare-preview-retry":
            from .six import prepare_preview_retry
            forward,reverse,_=prepare_preview_retry(args.ap.read_bytes(),args.cp.read_bytes())
            if args.output.exists():raise ValueError("Use a new private transition output directory")
            args.output.mkdir(parents=True)
            write_json(args.output/"forward.private.json",forward)
            write_json(args.output/"reverse.private.json",reverse)
            result={"status":forward["status"],"camera_io":False,
                    "changed_bytes":sum(window["bytes"] for component in forward["files"].values() for window in component["windows"]),
                    "physical_validation_required":True}
        elif args.command == "screen-patches":
            from . import screenpatches
            custom = screenpatches.load_custom_patches(args.patches_json) if args.patches_json else None
            result = screenpatches.generate_patches(
                args.donor,
                args.output,
                preset=args.preset,
                patches=custom,
                size=(args.width, args.height),
                match_donor_size=args.match_donor_size,
                color_space=args.color_space,
                prefix=args.prefix,
                start_index=args.start_index,
                quality=args.quality,
                exiftool_path=args.exiftool,
                allow_download=args.allow_download,
                overwrite=args.overwrite,
            )
        elif args.command == "screen-color":
            from . import screencolor, screencolormenu
            cp_bytes = args.cp.read_bytes()
            has_color_opts = bool(args.config_json or args.in_camera_menu or any(value is not None for value in (
                args.temp_ab, args.tint_gm, args.saturation, args.hue, args.contrast, args.rgb_trim, args.gamma)))
            if args.output is None:
                if args.disable or has_color_opts:
                    raise ValueError("Color options need --output; without it screen-color only inspects")
                info = screencolormenu.inspect_any(cp_bytes)
                result = {"active": info is not None, "screen_color": info, "camera_io": False}
            else:
                if args.disable and has_color_opts:
                    raise ValueError("--disable cannot be combined with color options")
                if args.disable:
                    norm = None
                else:
                    cfg = read_json(args.config_json) if args.config_json else {}
                    if not isinstance(cfg,dict):
                        raise ValueError("--config-json must contain an object of screen color options")
                    if cfg.get("normalized"):
                        raise ValueError("--config-json takes user options, not a normalized configuration")
                    if args.temp_ab is not None: cfg["temp_ab"] = args.temp_ab
                    if args.tint_gm is not None: cfg["tint_gm"] = args.tint_gm
                    if args.saturation is not None: cfg["saturation"] = args.saturation
                    if args.hue is not None: cfg["hue"] = args.hue
                    if args.contrast is not None: cfg["contrast"] = args.contrast
                    if args.rgb_trim is not None:
                        if any(not (25.0 <= v <= 100.0) for v in args.rgb_trim):
                            raise ValueError("--rgb-trim values must be within 25..100 percent")
                        r, g, b = (int(round(v * 1.28)) for v in args.rgb_trim)
                        cfg["rgb_gain_q7"] = [b, g, r]
                    if args.gamma is not None: cfg["gamma"] = args.gamma
                    if args.in_camera_menu: cfg["in_camera_menu"] = True
                    norm = screencolor.normalize(cfg)
                if norm and norm.get("in_camera_menu"):
                    raise ValueError("In-camera live menu mode requires A7_FIXED firmware composition via firmwarefeatures/desktopapp")
                if screencolormenu.live_hooks_present(cp_bytes):
                    raise ValueError("Cannot patch or disable a CP carrying the live in-camera screen color menu via CLI; rebuild from official 2.01")
                out_bytes = screencolor.plan(cp_bytes, norm)
                if args.output.exists() and args.output.samefile(args.cp):
                    raise ValueError("Write patched CP to a new output path instead of overwriting the source in place")
                args.output.write_bytes(out_bytes)
                info = screencolor.inspect(out_bytes)
                result = {
                    "active": info is not None,
                    "before_sha256": firmware.sha(cp_bytes),
                    "after_sha256": firmware.sha(out_bytes),
                    "screen_color": info,
                    "camera_io": False,
                    "physical_validation_required": info is not None,
                }
        else:
            data = read_json(args.candidate/"candidate.json")
            if data.get("schema") != "a7c2-look-candidate/1":
                raise ValueError("Unsupported candidate schema")
            plan = data["slot_plan"]
            project.check_bindings(plan,read_json(args.bindings))
            replacements = {}
            for look in data["looks"]:
                slot = look["slot"]
                if slot in replacements or slot not in plan["selected_slots"] or look.get("required_base") != "ST":
                    raise ValueError("Candidate slot plan differs")
                if not look["fit"]["convergence"]["converged"]:
                    raise ValueError("Fit did not converge; review it before preparing a transition")
                raw = (args.candidate/("slot"+str(slot)+".raw-s8.bin")).read_bytes()
                if firmware.sha(raw) != look["raw_sha256"]:
                    raise ValueError("Candidate table fingerprint differs")
                replacements[slot] = raw
            if set(replacements) != set(plan["selected_slots"]):
                raise ValueError("Missing candidate slot")
            integration=None
            if args.command == "prepare-six-program":
                from .sixbuild import build
                if set(replacements)!=set(range(1,7)):raise ValueError("A six-program build needs all six candidate slots")
                _,forward,reverse,integration=build(args.ap.read_bytes(),args.cp.read_bytes(),[replacements[i] for i in range(1,7)],args.native_cp.read_bytes())
            elif args.layout == "full7-v4":
                from .six import replace_tables
                forward,reverse,_=replace_tables(args.ap.read_bytes(),args.cp.read_bytes(),replacements)
            else:
                forward,reverse,_ = firmware.replace_tables(args.ap.read_bytes(),args.cp.read_bytes(),replacements)
            if args.output.exists():
                raise ValueError("Use a new private transition output directory")
            args.output.mkdir(parents=True)
            forward["slot_plan"] = plan
            forward["display_names_updated"] = False
            forward["candidate_sha256"] = fingerprint(args.candidate/"candidate.json")
            write_json(args.output/"forward.private.json",forward)
            write_json(args.output/"reverse.private.json",reverse)
            if integration is not None:write_json(args.output/"integration-required.json",integration)
            result = {"status":forward["status"],"selected_slots":list(replacements),"files":{k:{x:v[x] for x in ("before_sha256","after_sha256")} for k,v in forward["files"].items()},"camera_io":False}
        print(json.dumps(result,indent=2,ensure_ascii=False,allow_nan=False))
        return 0
    except (ValueError,KeyError,OSError,TypeError,RuntimeError) as exc:
        print("Error: "+str(exc),file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
