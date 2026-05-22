var dataFetched = false;

function selectUser(){

		var newEmployeeID = document.getElementById("UserSelect").options[document.getElementById("UserSelect").selectedIndex].value;

	    if (navigator.userAgent.indexOf("MSIE ") == -1)
    {
			document.getElementById("employeeRecord").innerHTML = document.getElementById(newEmployeeID).innerHTML;
    }
    else
    {
    		//IE is a buggy ....

		var TR = document.createElement("tr");
    	var TD0 = document.createElement("td");
    	var TD1 = document.createElement("td");
    	var TD2 = document.createElement("td");
    	var TD3 = document.createElement("td");
    	var TD4 = document.createElement("td");
    	
    	var text0 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[0].firstChild.nodeValue);
    	var text1 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[1].firstChild.nodeValue);
    	var text2 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[2].firstChild.nodeValue);
    	var text3 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[3].firstChild.nodeValue);
    	var text4 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[4].firstChild.nodeValue);

    	TD0.appendChild(text0);
    	TD1.appendChild(text1);
    	TD2.appendChild(text2);
    	TD3.appendChild(text3);
    	TD4.appendChild(text4);
    	
    	TR.appendChild(TD0);
    	TR.appendChild(TD1);
    	TR.appendChild(TD2);
    	TR.appendChild(TD3);
    	TR.appendChild(TD4);
    	
    	document.getElementById("employeeRecord").appendChild(TR);    	
    }   
    
}


function fetchUserData(){
	if(!dataFetched){
		dataFetched = true;		
		ajaxFunction(document.getElementById("userID").value);
	}
}





function ajaxFunction(userId)
  {
         
	var xmlHttp;
  try
    {

    // Firefox, Opera 8.0+, Safari
    xmlHttp=new XMLHttpRequest();

    }
  catch (e)
    {
 
    // Internet Explorer
    try
      {
      xmlHttp=new ActiveXObject("Msxml2.XMLHTTP");
      }
    catch (e)
      {
      try
        {
       
        xmlHttp=new ActiveXObject("Microsoft.XMLHTTP");
        }
      catch (e)
        {
        alert("Your browser does not support AJAX!");
        return false;
        }
      }
    }
    xmlHttp.onreadystatechange=function()
      {
      if(xmlHttp.readyState==4)
        {
        	var result = xmlHttp.responseText;
        	//We need to do this because IE is buggy
        	var newdiv = document.createElement("div");
        	// Avoid assigning the raw AJAX response to innerHTML, which would
        	// allow reflected Cross-Site Scripting (CWE-79) if the server echoes
        	// untrusted input back to the client. Instead, parse the response
        	// in an inert document and rebuild the expected <table>/<tr>/<td>
        	// structure using safe DOM APIs and textContent, so any HTML/script
        	// markup in the response is rendered as inert text.
        	var parser = new DOMParser();
        	var parsedDoc = parser.parseFromString(result, "text/html");
        	var srcTable = parsedDoc.querySelector("table");
        	if (srcTable) {
        		var safeTable = document.createElement("table");
        		var srcRows = srcTable.querySelectorAll("tr");
        		for (var r = 0; r < srcRows.length; r++) {
        			var srcRow = srcRows[r];
        			var safeRow = document.createElement("tr");
        			// Only preserve the row id if it matches a safe identifier
        			// pattern; the id is later used with getElementById and
        			// copied into another element via innerHTML, so it must not
        			// carry attribute-injection payloads.
        			var srcId = srcRow.getAttribute("id");
        			if (srcId && /^[A-Za-z0-9_-]+$/.test(srcId)) {
        				safeRow.id = srcId;
        			}
        			var srcCells = srcRow.querySelectorAll("td");
        			for (var c = 0; c < srcCells.length; c++) {
        				var safeCell = document.createElement("td");
        				safeCell.textContent = srcCells[c].textContent;
        				safeRow.appendChild(safeCell);
        			}
        			safeTable.appendChild(safeRow);
        		}
        		newdiv.appendChild(safeTable);
        	} else {
        		// Unexpected response shape (e.g. "No Results") — render as text.
        		newdiv.textContent = parsedDoc.body ? parsedDoc.body.textContent : result;
        	}
        	var container = document.getElementById("hiddenEmployeeRecords");
        	container.appendChild(newdiv);
        }
      }
    xmlHttp.open("GET","lessons/Ajax/clientSideFiltering.jsp?userId=" + userId,true);
    xmlHttp.send(null);
  }