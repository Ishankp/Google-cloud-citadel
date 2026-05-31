from google.adk.agents.llm_agent import Agent

root_agent = Agent(
    model='gemini-2.5-flash',
    name='root_agent',
    description='A helpful assistant for user questions.',
    instruction='Answer user questions to the best of your knowledge',
)



from pathlib import Path


async def get_repo_files_for_review(
    client,
    project_url: str,
    selected_folder: str = "",
    download_path: str = "temp_code/downloads",
):
    download_resp = await client.download_folder(
        project_url=project_url,
        path=selected_folder,
        download_path=download_path,
    )

    extracted_path = download_resp["result"]["extracted_path"]
    repo_root = Path(extracted_path)

    files = []

    for file_path in repo_root.rglob("*"):
        if file_path.is_file():
            content = file_path.read_text(
                encoding="utf-8",
                errors="ignore",
            )

            files.append({
                "path": str(file_path),
                "relative_path": str(file_path.relative_to(repo_root)),
                "content": content,
                "comments": [],
            })

    return {
        "download": download_resp,
        "repo_path": extracted_path,
        "files": files,
    }


 
def add_code_comment(
    review_data: dict,
    relative_path: str,
    line: int,
    comment: str,
    severity: str = "medium",
    category: str = "general",
    suggested_fix: str = "",
):
    for file in review_data["files"]:
        if file["relative_path"] == relative_path:
            file["comments"].append({
                "line": line,
                "severity": severity,
                "category": category,
                "comment": comment,
                "suggested_fix": suggested_fix,
            })
            return review_data

    raise ValueError(f"File not found: {relative_path}")